//! `gatelord principals|keys <account>`: what sshd asks at login. Reads the local copy only.

use std::fs;
use std::path::Path;

use crate::signed;

#[derive(Clone, Copy)]
pub enum Kind {
    Principals,
    Keys,
}

/// One line per allowed principal or key. Any doubt about the copy is an error, so sshd refuses.
pub fn lookup(
    kind: Kind,
    account: &str,
    server: &str,
    signers: &Path,
    state: &Path,
) -> Result<String, String> {
    // Resolved once, so list and signature come from the same version.
    let current = fs::canonicalize(state.join("current")).map_err(|e| format!("no list: {e}"))?;
    let (_, signed) = signed::read_verified(&current, signers)?;
    signed::check_age(signed.issued, signed::now())?;
    let lines = match kind {
        Kind::Principals => signed.list.principals(server, account),
        Kind::Keys => signed.list.keys(server, account),
    };
    Ok(lines.into_iter().map(|line| format!("{line}\n")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::{TempDir, keypair, put_signed, signers};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn answers_only_from_a_good_copy() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        let signers = signers(&dir, &public);
        let state = dir.path("state");
        let ask = |kind, account| lookup(kind, account, "web1", &signers, &state);
        let publish = |issued: u64| {
            let text = format!(
                "serial = 1\nissued = {issued}\n[people.carl]\nkeys = [\"{public} carl\"]\n\
                 [web1.deploy]\nallow = [\"carl\"]\n[web2.root]\nallow = [\"carl\"]\n"
            );
            put_signed(&state, &dir.path("key"), &text);
        };

        assert!(ask(Kind::Principals, "deploy").is_err(), "no copy");
        publish(signed::now());
        assert_eq!(ask(Kind::Principals, "deploy").unwrap(), "carl\n");
        assert_eq!(ask(Kind::Keys, "deploy").unwrap(), format!("{public}\n"));
        assert_eq!(ask(Kind::Principals, "root").unwrap(), "");

        publish(signed::now() - 8 * 86400);
        assert!(ask(Kind::Principals, "deploy").is_err(), "expired");
        publish(signed::now() + 3600);
        assert!(ask(Kind::Keys, "deploy").is_err(), "future");

        publish(signed::now());
        let list = state.join("current/list");
        fs::set_permissions(&list, fs::Permissions::from_mode(0o000)).unwrap();
        // Mode 0 does not stop root.
        if fs::read(&list).is_err() {
            assert!(ask(Kind::Principals, "deploy").is_err(), "unreadable");
        }
        fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).unwrap();
        let text = fs::read_to_string(&list).unwrap();
        fs::write(&list, text.replace("web2", "web1")).unwrap();
        assert!(ask(Kind::Principals, "root").is_err(), "changed by hand");
    }
}
