//! What the existing sshd setup says, as far as it decides who still gets in.

use std::fs;
use std::path::{Path, PathBuf};

const CONFIG_DIR: &str = "/etc/ssh";
const MAIN_CONFIG: &str = "/etc/ssh/sshd_config";
const MAX_INCLUDE_DEPTH: u8 = 16;
/// Keywords that, inside a Match block, change who gets in. `sshd -T` does not show them.
const GUARDED: [&str; 16] = [
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "authorizedprincipalscommand",
    "authorizedprincipalscommanduser",
    "authorizedprincipalsfile",
    "authorizedkeyscommand",
    "authorizedkeyscommanduser",
    "authorizedkeysfile",
    "trustedusercakeys",
    "permitrootlogin",
    "pubkeyauthentication",
    "allowusers",
    "denyusers",
    "allowgroups",
    "denygroups",
];

/// All values of `name` in the output of `sshd -T`.
pub fn values<'a>(settings: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    // OpenSSH 10.6 prints the names as written here, older releases in lowercase.
    settings.lines().filter_map(move |line| {
        let (key, value) = line.split_once(' ')?;
        key.eq_ignore_ascii_case(name).then_some(value)
    })
}

pub fn value<'a>(settings: &'a str, name: &'a str) -> Option<&'a str> {
    values(settings, name).next()
}

/// sshd's pattern matching: `*` is any text, `?` any one character.
fn wildcard(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t, mut star) = (0, 0, None);
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|&c| c == b'?' || c == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            p = at + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// Can root log in with a key or certificate at all? `groups` are the groups of root.
/// In doubt the answer is no: an `AllowUsers root@host` does not count, a `DenyUsers` one does.
pub fn root_may_log_in(settings: &str, groups: &[&str]) -> Result<(), String> {
    let permit = value(settings, "PermitRootLogin").unwrap_or("prohibit-password");
    if permit == "no" || permit == "forced-commands-only" {
        return Err(format!("sshd has `PermitRootLogin {permit}`"));
    }
    if value(settings, "PubkeyAuthentication") == Some("no") {
        return Err("sshd has `PubkeyAuthentication no`".into());
    }
    let in_groups = |pattern: &str| groups.iter().any(|group| wildcard(pattern, group));
    let denied = values(settings, "DenyUsers").any(|entry| {
        let user = entry.split_once('@').map_or(entry, |(user, _)| user);
        wildcard(user, "root")
    });
    if denied {
        return Err("sshd `DenyUsers` covers root".into());
    }
    let mut allowed = values(settings, "AllowUsers").peekable();
    if allowed.peek().is_some() && !allowed.any(|entry| wildcard(entry, "root")) {
        return Err("sshd `AllowUsers` does not list root".into());
    }
    if values(settings, "DenyGroups").any(in_groups) {
        return Err("sshd `DenyGroups` covers a group of root".into());
    }
    let mut allowed = values(settings, "AllowGroups").peekable();
    if allowed.peek().is_some() && !allowed.any(in_groups) {
        return Err("sshd `AllowGroups` lists no group of root".into());
    }
    Ok(())
}

/// Lines inside Match blocks, in sshd_config and what it includes, that change who gets in.
pub fn overriding_match_lines(root: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let main = root.join(MAIN_CONFIG.trim_start_matches('/'));
    if main.exists() {
        scan(root, &main, false, 0, &mut found)?;
    }
    Ok(found)
}

fn scan(
    root: &Path,
    file: &Path,
    mut in_match: bool,
    depth: u8,
    found: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(format!("{}: too many nested Include", file.display()));
    }
    let text = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    for (number, line) in String::from_utf8_lossy(&text).lines().enumerate() {
        // sshd also takes `Keyword=value` and a quoted keyword.
        let line = line.trim();
        let end = line.find(|c: char| c.is_ascii_whitespace() || c == '=');
        let (keyword, rest) = line.split_at(end.unwrap_or(line.len()));
        let keyword = keyword.trim_matches('"').to_ascii_lowercase();
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=');
        let at = || format!("{}:{}: {line}", file.display(), number + 1);
        if keyword == "match" {
            in_match = true;
        } else if keyword == "include" {
            for pattern in rest.split_ascii_whitespace() {
                if pattern.starts_with('#') {
                    break;
                }
                match included(root, pattern.trim_matches('"'))? {
                    Some(files) => {
                        for included in files {
                            // A Match inside the included file ends with that file.
                            scan(root, &included, in_match, depth + 1, found)?;
                        }
                    }
                    None => found.push(format!("{} (cannot follow this Include)", at())),
                }
            }
        } else if in_match && GUARDED.contains(&keyword.as_str()) {
            found.push(at());
        }
    }
    Ok(())
}

/// The files an `Include` pattern names, or `None` for patterns not understood here.
fn included(root: &Path, pattern: &str) -> Result<Option<Vec<PathBuf>>, String> {
    let path = Path::new(CONFIG_DIR).join(pattern);
    let path = root.join(path.strip_prefix("/").map_err(|e| e.to_string())?);
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(None);
    };
    let special = |text: &str| text.contains(['*', '?', '[']);
    if Path::new(pattern)
        .parent()
        .and_then(Path::to_str)
        .is_some_and(special)
        || name.contains('[')
    {
        return Ok(None);
    }
    if !special(name) {
        return Ok(Some(if path.exists() {
            vec![path]
        } else {
            Vec::new()
        }));
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(Vec::new())),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let found = entry.file_name();
        let found = found.to_string_lossy();
        // As glob(7): a leading dot must be written out.
        if (!found.starts_with('.') || name.starts_with('.')) && wildcard(name, &found) {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(Some(files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::TempDir;

    #[test]
    fn names_match_in_any_case() {
        for settings in ["TrustedUserCAKeys none\n", "trustedusercakeys none\n"] {
            assert_eq!(value(settings, "TrustedUserCAKeys"), Some("none"));
        }
        assert_eq!(
            value("AuthorizedKeysCommandUser x\n", "AuthorizedKeysCommand"),
            None
        );
    }

    #[test]
    fn wildcards() {
        for (pattern, text) in [
            ("root", "root"),
            ("r*t", "root"),
            ("*", ""),
            ("ro?t", "root"),
        ] {
            assert!(wildcard(pattern, text), "{pattern} {text}");
        }
        for (pattern, text) in [
            ("roo", "root"),
            ("!root", "root"),
            ("r?t", "root"),
            ("", "a"),
        ] {
            assert!(!wildcard(pattern, text), "{pattern} {text}");
        }
    }

    #[test]
    fn finds_match_lines_through_includes() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path("etc/ssh/d")).unwrap();
        let write = |name: &str, text: &str| fs::write(dir.path(name), text).unwrap();
        write(
            "etc/ssh/sshd_config",
            "PasswordAuthentication yes\n# Match all\nInclude /etc/ssh/d/*.conf\n\
             PermitRootLogin no\nMatch Group sftp\n  X11Forwarding no\n  Include extra\n",
        );
        // Its Match must not leak into the parent file.
        write("etc/ssh/d/1.conf", "Match User a\nAllowTcpForwarding no\n");
        write(
            "etc/ssh/d/.hidden.conf",
            "Match all\nTrustedUserCAKeys /x\n",
        );
        // Conditional because of where it is included.
        write("etc/ssh/extra", "Match=User=b\nAuthorizedKeysFile=/k\n");
        let found = overriding_match_lines(&dir.0).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("extra:2"), "{found:?}");

        write("etc/ssh/extra", "PasswordAuthentication yes\n");
        assert_eq!(overriding_match_lines(&dir.0).unwrap().len(), 1);
        write("etc/ssh/sshd_config", "Include /etc/*/x.conf\n");
        assert_eq!(overriding_match_lines(&dir.0).unwrap().len(), 1);
    }
}
