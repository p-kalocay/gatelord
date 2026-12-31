//! The signed list on disk: signature, age, and the atomic switch to a new version.
//!
//! A directory holds `current -> v.<id>/{list, list.sig}`, so list and signature change together.

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::list::{self, MAX_LIST_BYTES, Signed};

const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
const NAMESPACE: &str = "gatelord";
pub const SIGNER: &str = "gatelord-list";
pub const MAX_SIG_BYTES: usize = 8 * 1024;
const MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
/// Clock difference tolerated between the publisher and a server.
const MAX_AHEAD_SECS: u64 = 10 * 60;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn check_age(issued: u64, now: u64) -> Result<(), String> {
    if now.saturating_sub(issued) > MAX_AGE_SECS {
        Err("list has expired (signed more than 7 days ago)".into())
    } else if issued.saturating_sub(now) > MAX_AHEAD_SECS {
        Err(
            "list is signed in the future, check the clocks of the publisher and this server"
                .into(),
        )
    } else {
        Ok(())
    }
}

/// Whether OpenSSH can read `key`, a "type base64" line.
pub fn valid_key(key: &str) -> Result<bool, String> {
    let mut child = Command::new(SSH_KEYGEN)
        .args(["-l", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{SSH_KEYGEN}: {e}"))?;
    let written = child.stdin.take().map(|mut stdin| writeln!(stdin, "{key}"));
    let status = child.wait().map_err(|e| format!("{SSH_KEYGEN}: {e}"))?;
    Ok(status.success() && matches!(written, Some(Ok(()))))
}

/// One line of the `allowed_signers` file for a list public key.
pub fn signer_line(public_key: &str) -> String {
    format!("{SIGNER} namespaces=\"{NAMESPACE}\" {public_key}\n")
}

/// Writes `<file>.sig`.
pub fn sign(key: &Path, file: &Path) -> Result<(), String> {
    let status = Command::new(SSH_KEYGEN)
        .args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key)
        .arg(file)
        .status()
        .map_err(|e| format!("{SSH_KEYGEN}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("signing failed".into())
    }
}

/// Reads `dir/list` and returns it only if `dir/list.sig` is a good signature for those bytes.
/// Age and serial are for the caller to check.
pub fn read_verified(dir: &Path, signers: &Path) -> Result<(Vec<u8>, Signed), String> {
    let bytes = read_limited(&dir.join("list"), MAX_LIST_BYTES)?;
    let sig = dir.join("list.sig");
    let mut child = Command::new(SSH_KEYGEN)
        .args(["-Y", "verify", "-I", SIGNER, "-n", NAMESPACE, "-f"])
        .arg(signers)
        .arg("-s")
        .arg(&sig)
        .stdin(Stdio::piped())
        // Must not reach our stdout: sshd reads that as keys and principals.
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{SSH_KEYGEN}: {e}"))?;
    let written = child.stdin.take().map(|mut stdin| stdin.write_all(&bytes));
    let status = child.wait().map_err(|e| format!("{SSH_KEYGEN}: {e}"))?;
    if !status.success() || !matches!(written, Some(Ok(()))) {
        return Err("bad or missing signature".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "list is not UTF-8")?;
    let signed = list::parse_signed(text)?;
    Ok((bytes, signed))
}

pub fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let error = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(error)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// Sets the mode explicitly, so the umask cannot hide the list from nginx or the lookup user.
pub fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Creates `dir` and its missing parents, all open to readers whatever the umask.
/// Directories that are already there keep their mode.
fn create_public_dir(dir: &Path) -> Result<(), String> {
    // One by one: only what `create_dir` itself made may be chmodded. A look beforehand is
    // fooled by `a/missing/../b`, where `b` exists but cannot be seen until `missing` does.
    let parents_first: Vec<&Path> = dir
        .ancestors()
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    for path in parents_first.into_iter().rev() {
        match fs::create_dir(path) {
            Ok(()) => set_mode(path, 0o755)?,
            Err(_) if path.is_dir() => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(())
}

/// Creates `base` if needed and keeps other gatelord writers out until the file is dropped.
pub fn lock(base: &Path) -> Result<File, String> {
    let error = |e: std::io::Error| format!("{}: {e}", base.display());
    create_public_dir(base)?;
    let path = base.join("lock");
    let file = File::create(&path).map_err(error)?;
    // Whoever can open a lock file can hold the lock and stop all updates.
    set_mode(&path, 0o600)?;
    file.lock().map_err(error)?;
    Ok(file)
}

pub fn new_version_dir(base: &Path) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base.join(format!("v.{nanos}.{}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    set_mode(&dir, 0o755)?;
    Ok(dir)
}

/// Points `current` at `dir` in one step, and removes versions older than the one before.
/// An error means `current` still points where it did; later problems are only warnings.
pub fn switch_to(base: &Path, dir: &Path) -> Result<(), String> {
    let error = |e: std::io::Error| format!("{}: {e}", base.display());
    for file in [dir.join("list"), dir.join("list.sig")] {
        set_mode(&file, 0o644)?;
        File::open(&file)
            .and_then(|f| f.sync_all())
            .map_err(error)?;
    }
    File::open(dir).and_then(|f| f.sync_all()).map_err(error)?;

    let current = base.join("current");
    let previous = fs::read_link(&current).ok();
    let name = dir.file_name().ok_or("version directory has no name")?;
    let next = base.join("current.new");
    let _ = fs::remove_file(&next); // left over from an interrupted run, if any
    symlink(name, &next).map_err(error)?;
    fs::rename(&next, &current).map_err(error)?;

    // `dir` is live now. An error from here on would make the caller delete it.
    let kept = previous.as_ref().map(|p| p.as_os_str());
    if let Err(e) = tidy(base, name, kept) {
        eprintln!("gatelord: warning: {}: {e}", base.display());
    }
    Ok(())
}

/// Syncs the switch and removes versions other than `live` and `previous`.
fn tidy(base: &Path, live: &OsStr, previous: Option<&OsStr>) -> std::io::Result<()> {
    File::open(base)?.sync_all()?;
    // The previous version stays for readers that opened it just before the switch.
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let old = entry.file_name();
        if old.to_string_lossy().starts_with("v.")
            && old != live
            && Some(old.as_os_str()) != previous
        {
            // One that cannot be removed must not keep the others.
            if let Err(e) = fs::remove_dir_all(entry.path()) {
                eprintln!("gatelord: warning: {}: {e}", entry.path().display());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A temporary directory, removed when dropped.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("gatelord-test-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        pub fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Makes `<name>` and `<name>.pub`, and returns the public key line.
    pub fn keypair(dir: &TempDir, name: &str) -> String {
        let status = Command::new(SSH_KEYGEN)
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(dir.path(name))
            .status()
            .unwrap();
        assert!(status.success());
        let line = fs::read_to_string(dir.path(&format!("{name}.pub"))).unwrap();
        list::public_key(line.trim(), name).unwrap()
    }

    /// An `allowed_signers` file trusting the key `name`.
    pub fn signers(dir: &TempDir, public_key: &str) -> PathBuf {
        let path = dir.path("allowed_signers");
        fs::write(&path, signer_line(public_key)).unwrap();
        path
    }

    /// Writes `text` as `<base>/current`, signed by `key`, without the checks `publish` makes.
    pub fn put_signed(base: &Path, key: &Path, text: &str) {
        let _lock = lock(base).unwrap();
        let version = new_version_dir(base).unwrap();
        fs::write(version.join("list"), text).unwrap();
        sign(key, &version.join("list")).unwrap();
        switch_to(base, &version).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const TEXT: &str = "serial = 1\nissued = 1\n[web1.deploy]\nallow = []\n";

    #[test]
    fn expiry() {
        let now = 100 * MAX_AGE_SECS;
        assert!(check_age(now, now).is_ok());
        assert!(check_age(now - MAX_AGE_SECS, now).is_ok());
        assert!(check_age(now - MAX_AGE_SECS - 1, now).is_err());
        assert!(check_age(now + MAX_AHEAD_SECS, now).is_ok());
        assert!(check_age(now + MAX_AHEAD_SECS + 1, now).is_err());
    }

    #[test]
    fn signature() {
        let dir = TempDir::new();
        let good = keypair(&dir, "good");
        keypair(&dir, "other");
        let signers = signers(&dir, &good);
        let base = dir.path("base");
        let current = base.join("current");

        put_signed(&base, &dir.path("good"), TEXT);
        assert_eq!(read_verified(&current, &signers).unwrap().1.serial, 1);

        put_signed(&base, &dir.path("other"), TEXT);
        assert!(read_verified(&current, &signers).is_err(), "wrong key");

        put_signed(&base, &dir.path("good"), TEXT);
        fs::write(current.join("list"), format!("{TEXT}# changed\n")).unwrap();
        assert!(read_verified(&current, &signers).is_err(), "changed list");

        fs::remove_file(current.join("list.sig")).unwrap();
        assert!(read_verified(&current, &signers).is_err(), "no signature");

        fs::write(current.join("list"), TEXT).unwrap();
        let status = Command::new(SSH_KEYGEN)
            .args(["-q", "-Y", "sign", "-n", "file", "-f"])
            .arg(dir.path("good"))
            .arg(current.join("list"))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            read_verified(&current, &signers).is_err(),
            "wrong namespace"
        );
    }

    #[test]
    fn switch_keeps_only_the_last_two_versions() {
        let dir = TempDir::new();
        keypair(&dir, "key");
        let base = dir.path("base");
        for _ in 0..4 {
            put_signed(&base, &dir.path("key"), TEXT);
        }
        let versions = fs::read_dir(&base)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("v.")
            })
            .count();
        assert_eq!(versions, 2);
    }
}
