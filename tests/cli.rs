//! The program as it is run.

use std::fs;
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
