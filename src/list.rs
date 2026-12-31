//! The allow list: the file you edit, and the signed copy made from it.

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use crate::signed;

pub const MAX_LIST_BYTES: usize = 1024 * 1024;

const PEOPLE: &str = "people";
/// The fields `publish` writes on top, so no server can be called like one.
const HEADER: [&str; 2] = ["serial", "issued"];
const KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// A checked list. Every name and key in it is safe to hand to sshd as it is.
#[derive(Debug)]
pub struct List {
    /// name -> keys, each "type base64"
    people: BTreeMap<String, Vec<String>>,
    /// (server, account) -> names
    rules: BTreeMap<(String, String), BTreeSet<String>>,
}

#[derive(Debug)]
pub struct Signed {
    pub serial: u64,
    /// Unix time of signing, in seconds.
    pub issued: u64,
    pub list: List,
}

impl List {
    /// Asks OpenSSH about every key; for the publisher, too slow for each login.
    pub fn check_keys(&self) -> Result<(), String> {
        for (name, keys) in &self.people {
            for key in keys {
                if !signed::valid_key(key)? {
                    return Err(format!(
                        "people.{name}: OpenSSH cannot read this key: {key:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Certificate principals allowed to log in: the names of the people.
    pub fn principals(&self, server: &str, account: &str) -> Vec<&str> {
        let rule = self.rules.get(&(server.to_owned(), account.to_owned()));
        rule.into_iter().flatten().map(String::as_str).collect()
    }

    /// The accounts the list names on `server`, each with the people allowed.
    pub fn accounts(&self, server: &str) -> Vec<(&str, Vec<&str>)> {
        let here = self.rules.iter().filter(|((name, _), _)| name == server);
        here.map(|((_, account), names)| {
            (account.as_str(), names.iter().map(String::as_str).collect())
        })
        .collect()
    }

    /// Plain keys allowed to log in.
    pub fn keys(&self, server: &str, account: &str) -> Vec<&str> {
        let keys: BTreeSet<&str> = self
            .principals(server, account)
            .into_iter()
            .flat_map(|name| &self.people[name])
            .map(String::as_str)
            .collect();
        keys.into_iter().collect()
    }
}

/// The file you edit: no `serial`, no `issued`.
pub fn parse(text: &str) -> Result<List, String> {
    // Valid at the start of this file, but not below the lines `publish` writes on top.
    if text.starts_with('\u{feff}') {
        return Err("the file starts with a byte order mark, save it as UTF-8 without one".into());
    }
    from_table(table(text)?)
}

/// The published file: the edited file with `serial` and `issued` on top.
pub fn parse_signed(text: &str) -> Result<Signed, String> {
    let mut table = table(text)?;
    let serial = take_number(&mut table, "serial")?;
    let issued = take_number(&mut table, "issued")?;
    Ok(Signed {
        serial,
        issued,
        list: from_table(table)?,
    })
}

fn table(text: &str) -> Result<Table, String> {
    if text.len() > MAX_LIST_BYTES {
        return Err(format!("list is larger than {MAX_LIST_BYTES} bytes"));
    }
    text.parse::<Table>().map_err(|e| e.to_string())
}

fn take_number(table: &mut Table, field: &str) -> Result<u64, String> {
    table
        .remove(field)
        .as_ref()
        .and_then(Value::as_integer)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| format!("`{field}` is missing or not a positive number"))
}

fn from_table(mut table: Table) -> Result<List, String> {
    let mut people = BTreeMap::new();
    if let Some(value) = table.remove(PEOPLE) {
        for (name, person) in into_table(value, PEOPLE)? {
            check_name(&name)?;
            let at = format!("people.{name}");
            let keys = person_keys(person, &at)?;
            people.insert(name, keys);
        }
    }
    let mut rules = BTreeMap::new();
    for (server, accounts) in table {
        if HEADER.contains(&server.as_str()) {
            return Err(format!(
                "{server:?} is reserved: `publish` writes `serial` and `issued` itself"
            ));
        }
        check_name(&server)?;
        for (account, rule) in into_table(accounts, &server)? {
            check_name(&account)?;
            let names = allowed_names(rule, &format!("{server}.{account}"), &people)?;
            rules.insert((server.clone(), account), names);
        }
    }
    // An empty or cut-off file must not silently remove all access.
    if rules.is_empty() {
        return Err("no [<server>.<account>] section in the list".into());
    }
    Ok(List { people, rules })
}

fn person_keys(value: Value, at: &str) -> Result<Vec<String>, String> {
    let mut fields = into_table(value, at)?;
    let keys = match fields.remove("keys") {
        Some(value) => strings(value, &format!("{at}.keys"))?,
        None => Vec::new(),
    };
    no_more_fields(&fields, at)?;
    keys.iter().map(|line| public_key(line, at)).collect()
}

fn allowed_names(
    value: Value,
    at: &str,
    people: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeSet<String>, String> {
    let mut fields = into_table(value, at)?;
    let allow = fields
        .remove("allow")
        .ok_or_else(|| format!("{at}: `allow` is missing"))?;
    no_more_fields(&fields, at)?;
    let names = strings(allow, &format!("{at}.allow"))?;
    if let Some(unknown) = names.iter().find(|name| !people.contains_key(*name)) {
        return Err(format!("{at}: {unknown:?} is not in [people]"));
    }
    Ok(names.into_iter().collect())
}

/// Accepts "type base64 [comment]" and returns "type base64". The key type comes first,
/// so no authorized_keys option can get in; the comment is dropped.
pub fn public_key(line: &str, at: &str) -> Result<String, String> {
    let bad = || format!("{at}: not a public key line: {line:?}");
    if line.chars().any(char::is_control) {
        return Err(bad());
    }
    let mut words = line.split_ascii_whitespace();
    let (Some(kind), Some(blob)) = (words.next(), words.next()) else {
        return Err(bad());
    };
    let base64 = blob.starts_with("AAAA")
        && blob.len() % 4 == 0
        && blob
            .trim_end_matches('=')
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !KEY_TYPES.contains(&kind) || !base64 {
        return Err(bad());
    }
    Ok(format!("{kind} {blob}"))
}

/// Names go into sshd output and file paths, so only a small set of characters is allowed.
pub fn check_name(name: &str) -> Result<(), String> {
    let first = name.bytes().next();
    let ok = name.len() <= 64
        && first.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad name {name:?}: use letters, digits, '.', '_', '-' (not first '.' or '-'), at most 64"
        ))
    }
}

fn into_table(value: Value, at: &str) -> Result<Table, String> {
    match value {
        Value::Table(table) => Ok(table),
        _ => Err(format!("{at}: expected a section")),
    }
}

fn strings(value: Value, at: &str) -> Result<Vec<String>, String> {
    let error = || format!("{at}: expected a list of strings");
    let Value::Array(items) = value else {
        return Err(error());
    };
    items
        .into_iter()
        .map(|item| match item {
            Value::String(s) => Ok(s),
            _ => Err(error()),
        })
        .collect()
}

pub fn no_more_fields(fields: &Table, at: &str) -> Result<(), String> {
    match fields.keys().next() {
        Some(field) => Err(format!("{at}: unknown field {field:?}")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc";

    fn example() -> String {
        format!(
            "[people.carl]\nkeys = [\"{KEY} carl@laptop\"]\n\n\
             [people.dana]\n\n\
             [web1.deploy]\nallow = [\"carl\", \"dana\"]\n"
        )
    }

    #[test]
    fn lists_principals_and_keys() {
        let list = parse(&example()).unwrap();
        assert_eq!(list.principals("web1", "deploy"), ["carl", "dana"]);
        assert_eq!(list.keys("web1", "deploy"), [KEY]);
        assert!(list.principals("web1", "root").is_empty());
        assert!(list.keys("web2", "deploy").is_empty());
    }

    #[test]
    fn rejects_bad_lists() {
        let rule = "[web1.deploy]\nallow = []\n";
        let person = |key: &str| format!("[people.carl]\nkeys = [{key}]\n{rule}");
        let bad = [
            String::new(),
            "not toml [".into(),
            "[people.carl]\n".into(),
            format!("serial = 1\n{rule}"),
            "[web1.deploy]\nallow = [\"nobody\"]\n".into(),
            "[web1.deploy]\n".into(),
            "[web1.deploy]\nallow = \"carl\"\n".into(),
            "[web1.deploy]\nallow = [1]\n".into(),
            format!("{rule}extra = 1\n"),
            format!("[people.carl]\nshell = \"x\"\n{rule}"),
            format!("[people.deploy]\nallow = []\n{rule}"),
            "web1 = 1\n".into(),
            "[web1.deploy.more]\nallow = []\n".into(),
            "[web1.\"-oops\"]\nallow = []\n".into(),
            "[web1.\"a b\"]\nallow = []\n".into(),
            "[web1.\"a\\nb\"]\nallow = []\n".into(),
            "[\"we\\\"b\".deploy]\nallow = []\n".into(),
            format!("[people.\"-carl\"]\n{rule}"),
            format!("[people.\"a,b\"]\n{rule}"),
            format!("[people.\"#a\"]\n{rule}"),
            format!("[people.\"\"]\n{rule}"),
            format!("[people.{}]\n{rule}", "a".repeat(65)),
            person(&format!("'no-pty {KEY}'")),
            person(&format!("'command=\"sh\" {KEY}'")),
            person(&format!("\"{KEY}\\nssh-rsa AAAAB3Nz\"")),
            person(&format!("\"{KEY} x\\r\"")),
            person("'ssh-ed25519'"),
            person("'ssh-ed25519 AAAA\"'"),
            person("'ssh-ed25519 hello'"),
            person("'ssh-dss AAAAB3Nz'"),
            person("'ssh-ed25519-cert-v01@openssh.com AAAAB3Nz'"),
            format!("{rule}{}", "#".repeat(MAX_LIST_BYTES)),
        ];
        for text in bad {
            let short: String = text.chars().take(80).collect();
            assert!(parse(&text).is_err(), "accepted: {short:?}");
        }
    }

    #[test]
    fn signed_list_needs_serial_and_issued() {
        let signed = parse_signed(&format!("serial = 7\nissued = 100\n{}", example())).unwrap();
        assert_eq!((signed.serial, signed.issued), (7, 100));
        for header in [
            "",
            "serial = 7\n",
            "issued = 100\n",
            "serial = -1\nissued = 1\n",
        ] {
            assert!(
                parse_signed(&format!("{header}{}", example())).is_err(),
                "{header:?}"
            );
        }
    }
}
