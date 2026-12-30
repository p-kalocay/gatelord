//! The program as it is run.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_gatelord");

fn gatelord(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

/// A new temporary directory, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("gatelord-cli-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn check_rejects_the_server_names_publish_cannot_take() {
    let dir = TempDir::new("names");
    let list = dir.path("list.toml");
    for name in ["serial", "issued"] {
        fs::write(&list, format!("[{name}.root]\nallow = []\n")).unwrap();
        let output = gatelord(&["check", &list]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{name}");
        assert!(error.contains("reserved"), "{name}: {error}");
    }
}

#[test]
fn publish_under_a_strict_umask_is_still_readable_by_the_web_server() {
    let dir = TempDir::new("umask");
    let (key, list) = (dir.path("key"), dir.path("list.toml"));
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", &key])
        .status()
        .unwrap();
    assert!(made.success());
    fs::write(&list, "[web1.deploy]\nallow = []\n").unwrap();
    // A directory that was there before and is private stays private.
    let private = dir.path("private");
    DirBuilder::new().mode(0o700).create(&private).unwrap();
    let out = format!("{private}/new/public");

    let published = Command::new("sh")
        .args(["-c", "umask 077; exec \"$0\" \"$@\"", BIN, "publish"])
        .args(["--list", &list, "--key", &key, "--out", &out])
        .status()
        .unwrap();
    assert!(published.success());

    let mode = |path: &str| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&private), 0o700);
    assert_eq!(mode(&format!("{private}/new")), 0o755);
    assert_eq!(mode(&out), 0o755);
    assert_eq!(mode(&format!("{out}/current")), 0o755);
    assert_eq!(mode(&format!("{out}/current/list")), 0o644);
    assert_eq!(mode(&format!("{out}/current/list.sig")), 0o644);
    assert_eq!(mode(&format!("{out}/lock")), 0o600);
    assert_eq!(mode(&key), 0o600);
}

#[test]
fn publish_through_a_missing_directory_leaves_existing_modes_alone() {
    let dir = TempDir::new("dotdot");
    let (key, list) = (dir.path("key"), dir.path("list.toml"));
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", &key])
        .status()
        .unwrap();
    assert!(made.success());
    fs::write(&list, "[web1.deploy]\nallow = []\n").unwrap();
    let private = dir.path("priv");
    DirBuilder::new().mode(0o700).create(&private).unwrap();
    let out = dir.path("nope/../priv");

    let published = gatelord(&["publish", "--list", &list, "--key", &key, "--out", &out]);
    assert!(published.status.success(), "{published:?}");

    let mode = fs::metadata(&private).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn help_and_version_succeed_on_stdout() {
    for flag in ["--help", "-h"] {
        let output = gatelord(&[flag]);
        assert!(output.status.success(), "{flag}");
        assert!(output.stdout.starts_with(b"usage:"), "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");
    }
    for flag in ["--version", "-V"] {
        let output = gatelord(&[flag]);
        assert!(output.status.success(), "{flag}");
        let version = format!("gatelord {}\n", env!("CARGO_PKG_VERSION"));
        assert_eq!(String::from_utf8_lossy(&output.stdout), version, "{flag}");
    }
    assert!(!gatelord(&[]).status.success(), "no command is an error");
}

#[test]
fn check_rejects_what_only_the_published_form_shows() {
    let dir = TempDir::new("published");
    let list = dir.path("list.toml");
    let rule = "[web1.deploy]\nallow = []\n";
    let byte_order_mark = format!("\u{feff}{rule}");
    let no_room_for_the_header = format!("{rule}{}", "#".repeat(1024 * 1024 - rule.len()));
    for (text, reason) in [
        (byte_order_mark, "byte order mark"),
        (no_room_for_the_header, "larger than 1048576 bytes"),
    ] {
        fs::write(&list, &text).unwrap();
        let output = gatelord(&["check", &list]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{reason}");
        assert!(error.contains(reason), "{reason}: {error}");
    }
}
