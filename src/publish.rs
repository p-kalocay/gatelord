//! `gatelord publish`: number, time, sign, put online.

use std::fs;
use std::path::Path;

use crate::list::{self, MAX_LIST_BYTES};
use crate::signed;

/// The published form of an edited list. Parsing it can fail where the edited file parses
/// (size, a byte order mark), so `check` parses it too.
pub fn signed_text(serial: u64, issued: u64, source: &str) -> String {
    format!("serial = {serial}\nissued = {issued}\n{source}")
}

/// Publishes `list_file`, or with `resign` the last published content with a new time,
/// so that edits not yet published never go live on their own. Returns the new serial.
/// On any error the old output stays.
pub fn publish(list_file: &Path, key: &Path, out: &Path, resign: bool) -> Result<u64, String> {
    let _lock = signed::lock(out)?;
    let current = out.join("current");
    let previous = if current.symlink_metadata().is_ok() {
        let bytes = signed::read_limited(&current.join("list"), MAX_LIST_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| "published list is not UTF-8")?;
        let serial = list::parse_signed(&text)
            .map_err(|e| format!("published list: {e}"))?
            .serial;
        Some((serial, text))
    } else {
        None
    };

    let source = if resign {
        let (_, text) = previous.as_ref().ok_or("nothing published yet")?;
        // The first two lines are `serial` and `issued`, written below.
        text.splitn(3, '\n').nth(2).unwrap_or_default().to_owned()
    } else {
        let bytes = signed::read_limited(list_file, MAX_LIST_BYTES)?;
        String::from_utf8(bytes).map_err(|_| "list is not UTF-8")?
    };
    let at = |e: String| format!("{}: {e}", list_file.display());
    let parsed = list::parse(&source).map_err(at)?;
    // Not when signing again: that must keep working, or the published list expires.
    if !resign {
        parsed.check_keys().map_err(at)?;
    }

    let now = signed::now();
    // At least the clock, so a publisher that lost its output does not start below the servers.
    let serial = previous.map_or(now, |(last, _)| now.max(last + 1));
    let text = signed_text(serial, now, &source);
    list::parse_signed(&text)?;

    let version = signed::new_version_dir(out)?;
    let result = fs::write(version.join("list"), &text)
        .map_err(|e| format!("{}: {e}", version.display()))
        .and_then(|()| signed::sign(key, &version.join("list")))
        .and_then(|()| signed::switch_to(out, &version));
    if result.is_err() {
        let _ = fs::remove_dir_all(&version); // the error that matters is already in `result`
    }
    result.map(|()| serial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::{TempDir, keypair, signers};

    const LIST: &str = "[people.carl]\n[web1.deploy]\nallow = [\"carl\"]\n";

    #[test]
    fn serial_rises_and_broken_edits_never_go_live() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        let signers = signers(&dir, &public);
        let (file, key, out) = (dir.path("list.toml"), dir.path("key"), dir.path("public"));
        let read = || signed::read_verified(&out.join("current"), &signers).unwrap();

        assert!(
            publish(&file, &key, &out, true).is_err(),
            "nothing to sign again"
        );
        fs::write(&file, LIST).unwrap();
        let first = publish(&file, &key, &out, false).unwrap();
        let (bytes, list) = read();
        assert_eq!(list.serial, first);
        assert!(signed::check_age(list.issued, signed::now()).is_ok());

        fs::write(&file, "[web1.deploy]\nallow = [\"nobody\"]\n").unwrap();
        assert!(publish(&file, &key, &out, false).is_err());
        assert_eq!(read().0, bytes, "old output stays");

        // A finished but unpublished edit is not picked up by signing again.
        fs::write(&file, "[web1.root]\nallow = []\n").unwrap();
        let second = publish(&file, &key, &out, true).unwrap();
        assert!(second > first);
        let (bytes, list) = read();
        assert_eq!(list.list.principals("web1", "deploy"), ["carl"]);
        assert!(String::from_utf8(bytes).unwrap().ends_with(LIST));

        fs::write(
            &file,
            format!("[people.eve]\nkeys = [\"ssh-ed25519 AAAAB3Nz\"]\n{LIST}"),
        )
        .unwrap();
        let error = publish(&file, &key, &out, false).unwrap_err();
        assert!(error.contains("people.eve"), "{error}");

        assert!(publish(&file, &dir.path("no-key"), &out, false).is_err());
        assert_eq!(read().1.serial, second);
    }

    #[test]
    fn a_failed_cleanup_keeps_the_new_version_live() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        let signers = signers(&dir, &public);
        let (file, key, out) = (dir.path("list.toml"), dir.path("key"), dir.path("public"));
        fs::write(&file, LIST).unwrap();
        publish(&file, &key, &out, false).unwrap();
        // Looks like an old version, but `remove_dir_all` cannot remove a plain file.
        fs::write(out.join("v.stray"), "").unwrap();

        // Twice: the second has an older version to keep as well.
        for _ in 0..2 {
            let serial = publish(&file, &key, &out, false).unwrap();
            let (_, live) = signed::read_verified(&out.join("current"), &signers).unwrap();
            assert_eq!(live.serial, serial);
        }
    }
}
