//! `gatelord install` / `uninstall`: set up or remove gatelord on a server.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::fetch::{self, Config, Outcome};
use crate::list::{self, List};
use crate::signed;

pub const BINARY: &str = "/usr/local/lib/gatelord/gatelord";
pub const CONFIG: &str = "/etc/gatelord/config.toml";
pub const SIGNERS: &str = "/etc/gatelord/allowed_signers";
pub const COPY: &str = "/var/lib/gatelord/copy";
const CA: &str = "/etc/gatelord/ca.crt";
const USER_CA: &str = "/etc/gatelord/user_ca.pub";
const SERVICE: &str = "/etc/systemd/system/gatelord-fetch.service";
const TIMER: &str = "/etc/systemd/system/gatelord-fetch.timer";
// sshd keeps the first value it reads, so the file name must sort early.
const DROP_IN: &str = "/etc/ssh/sshd_config.d/00-gatelord.conf";
const FETCH_USER: &str = "gatelord-fetch";
const LOOKUP_USER: &str = "gatelord-lookup";
const FILES: [&str; 8] = [
    BINARY, CONFIG, SIGNERS, CA, USER_CA, SERVICE, TIMER, DROP_IN,
];
/// Parents first.
const OWN_DIRS: [&str; 4] = [
    "/etc/gatelord",
    "/usr/local/lib/gatelord",
    "/var/lib/gatelord",
    COPY,
];

const SERVICE_UNIT: &str = "[Unit]
Description=gatelord: refresh the local access list

[Service]
Type=oneshot
User=gatelord-fetch
ExecStart=/usr/local/lib/gatelord/gatelord fetch
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gatelord/copy
";

const TIMER_UNIT: &str = "[Unit]
Description=gatelord: refresh every 30 seconds

[Timer]
OnActiveSec=5
OnUnitActiveSec=30
AccuracySec=1s

[Install]
WantedBy=timers.target
";

/// Runs a command and returns its standard output.
pub type Run<'a> = dyn Fn(&str, &[&str]) -> Result<String, String> + 'a;

/// The machine being changed. Tests give it a temporary `root` and a fake `run`.
pub struct Host<'a> {
    pub root: &'a Path,
    pub run: &'a Run<'a>,
}

pub fn run_command(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(format!(
            "`{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub struct Options {
    pub server: String,
    pub url: String,
    pub signer: PathBuf,
    pub ca: Option<PathBuf>,
    pub user_ca: Option<PathBuf>,
    pub allow_no_root: bool,
}

pub fn owner(path: &str) -> Result<u32, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(metadata.uid())
}

pub fn require_root() -> Result<(), String> {
    if owner("/proc/self")? == 0 {
        Ok(())
    } else {
        Err("run as root (with --dry-run too, to read the sshd settings)".into())
    }
}

/// Downloads the list the way the server will, into a temporary directory.
pub fn download_once(options: &Options) -> Result<List, String> {
    let dir = std::env::temp_dir().join(format!("gatelord-install-{}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let result = download_into(options, &dir);
    fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    result
}

fn download_into(options: &Options, dir: &Path) -> Result<List, String> {
    let signers = dir.join("allowed_signers");
    let state = dir.join("state");
    fs::write(&signers, signer_file(options)?).map_err(|e| e.to_string())?;
    match fetch::fetch(&config(options, options.ca.clone())?, &signers, &state)? {
        Outcome::Updated(_) => Ok(signed::read_verified(&state.join("current"), &signers)?
            .1
            .list),
        Outcome::Unreachable(why) => Err(format!("cannot download the list: {why}")),
        Outcome::Unchanged => Err("unexpected: list unchanged in an empty directory".into()),
    }
}

fn config(options: &Options, ca: Option<PathBuf>) -> Result<Config, String> {
    let config = Config {
        server: options.server.clone(),
        url: options.url.clone(),
        ca,
    };
    config.check()?;
    Ok(config)
}

/// A file with exactly one public key, without comment or options.
fn public_key_file(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    list::public_key(text.trim_end(), &path.display().to_string())
}

fn signer_file(options: &Options) -> Result<String, String> {
    Ok(signed::signer_line(&public_key_file(&options.signer)?))
}

/// Would someone still get into root here with a certificate or a key from the list?
fn root_access(list: &List, server: &str, trusts_user_ca: bool) -> bool {
    !list.keys(server, "root").is_empty()
        || (trusts_user_ca && !list.principals(server, "root").is_empty())
}

fn sshd_value<'a>(settings: &'a str, name: &str) -> Option<&'a str> {
    // OpenSSH 10.6 prints the names as written here, older releases in lowercase.
    settings.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        key.eq_ignore_ascii_case(name).then_some(value)
    })
}

/// The sshd settings gatelord needs, as `(name in sshd -T, value)`.
fn sshd_settings(user_ca: bool) -> Vec<(&'static str, String)> {
    let mut settings = vec![
        (
            "AuthorizedPrincipalsCommand",
            format!("{BINARY} principals %u"),
        ),
        ("AuthorizedPrincipalsCommandUser", LOOKUP_USER.into()),
        ("AuthorizedKeysCommand", format!("{BINARY} keys %u")),
        ("AuthorizedKeysCommandUser", LOOKUP_USER.into()),
        ("PasswordAuthentication", "no".into()),
        ("KbdInteractiveAuthentication", "no".into()),
    ];
    if user_ca {
        settings.push(("TrustedUserCAKeys", USER_CA.into()));
    }
    settings
}

fn drop_in(user_ca: bool) -> String {
    let mut text =
        String::from("# Written by gatelord install. authorized_keys files keep working.\n");
    for (name, value) in sshd_settings(user_ca) {
        text.push_str(&format!("{name} {value}\n"));
    }
    text
}

impl Host<'_> {
    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        (self.run)(program, args)
    }

    fn sshd(&self, flag: &str) -> Result<String, String> {
        // Not always in PATH, and sshd wants to be started with a full path.
        let program = ["/usr/sbin/sshd", "/usr/bin/sshd"]
            .into_iter()
            .find(|path| Path::new(path).exists())
            .ok_or("sshd not found")?;
        self.run(program, &[flag])
    }

    fn ssh_unit(&self) -> &'static str {
        // Debian calls it ssh, most others sshd.
        match self.run("systemctl", &["cat", "ssh.service"]) {
            Ok(_) => "ssh",
            Err(_) => "sshd",
        }
    }

    /// Restart, not reload: a reload kills sshd where `ssh.socket` is on too (Debian 13 template).
    fn restart_sshd(&self) -> Result<(), String> {
        let unit = self.ssh_unit();
        self.sshd("-t")?;
        self.run("systemctl", &["restart", unit])?;
        self.run("systemctl", &["is-active", unit])?;
        Ok(())
    }

    fn user_exists(&self, user: &str) -> bool {
        self.run("getent", &["passwd", user]).is_ok()
    }

    /// Replaces the file in one step.
    fn write(&self, path: &str, content: &[u8], mode: u32) -> Result<(), String> {
        let path = self.path(path);
        let new = path.with_added_extension("new");
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        fs::write(&new, content).map_err(error)?;
        signed::set_mode(&new, mode)?;
        fs::rename(&new, &path).map_err(error)
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        match fs::remove_file(self.path(path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {e}")),
            _ => Ok(()),
        }
    }

    fn read(&self, path: &str) -> Result<Option<Saved>, String> {
        let full = self.path(path);
        let error = |e: std::io::Error| format!("{path}: {e}");
        if !full.exists() {
            return Ok(None);
        }
        let mode = fs::metadata(&full).map_err(error)?.permissions().mode();
        Ok(Some((fs::read(&full).map_err(error)?, mode & 0o7777)))
    }
}

/// Content and mode of a file.
type Saved = (Vec<u8>, u32);

/// What was there before, to put back when a step fails.
struct Before {
    files: Vec<(&'static str, Option<Saved>)>,
    missing_dirs: Vec<&'static str>,
    missing_users: Vec<&'static str>,
}

impl Before {
    fn take(host: &Host) -> Result<Before, String> {
        Ok(Before {
            files: FILES
                .into_iter()
                .map(|path| Ok((path, host.read(path)?)))
                .collect::<Result<_, String>>()?,
            missing_dirs: OWN_DIRS
                .into_iter()
                .filter(|dir| !host.path(dir).exists())
                .collect(),
            missing_users: [FETCH_USER, LOOKUP_USER]
                .into_iter()
                .filter(|user| !host.user_exists(user))
                .collect(),
        })
    }

    fn had(&self, path: &str) -> bool {
        self.files
            .iter()
            .any(|(p, old)| *p == path && old.is_some())
    }

    /// Tries every step and returns what failed.
    fn restore(&self, host: &Host, restart: bool) -> Vec<String> {
        let mut failed = Vec::new();
        let mut note = |result: Result<(), String>| failed.extend(result.err());
        let run = |program: &str, args: &[&str]| host.run(program, args).map(drop);
        if !self.had(TIMER) && host.path(TIMER).exists() {
            note(run(
                "systemctl",
                &["disable", "--now", "gatelord-fetch.timer"],
            ));
        }
        for (path, old) in &self.files {
            note(match old {
                Some((content, mode)) => host.write(path, content, *mode),
                None => host.remove(path),
            });
        }
        note(run("systemctl", &["daemon-reload"]));
        if restart {
            note(host.restart_sshd());
        }
        if self.missing_dirs.contains(&COPY) && host.path(COPY).exists() {
            note(fs::remove_dir_all(host.path(COPY)).map_err(|e| format!("{COPY}: {e}")));
        }
        for dir in self.missing_dirs.iter().rev() {
            // Only removes an empty directory; anything else in it is not ours to delete.
            let _ = fs::remove_dir(host.path(dir));
        }
        for user in &self.missing_users {
            if host.user_exists(user) {
                note(run("userdel", &[user]));
            }
        }
        failed
    }
}

/// `list` is the list downloaded with `options`, see [`download_once`].
pub fn install(host: &Host, options: &Options, list: &List, dry_run: bool) -> Result<(), String> {
    let installed_config = config(options, options.ca.as_ref().map(|_| CA.into()))?.to_toml()?;
    let signers = signer_file(options)?;
    let ca = options
        .ca
        .as_ref()
        .map(|path| fs::read(path).map_err(|e| format!("{}: {e}", path.display())))
        .transpose()?;
    let user_ca = options
        .user_ca
        .as_deref()
        .map(public_key_file)
        .transpose()?;

    host.sshd("-t")
        .map_err(|e| format!("sshd settings are already broken, fix them first: {e}"))?;
    let settings = host.sshd("-T")?;
    let trusts_user_ca = user_ca.is_some()
        // Our own file does not count: without --user-ca it is removed below.
        || sshd_value(&settings, "TrustedUserCAKeys")
            .is_some_and(|value| value != "none" && value != USER_CA);
    if !options.allow_no_root && !root_access(list, &options.server, trusts_user_ca) {
        return Err(format!(
            "the list gives no certificate or key access to root on {:?}. Add it to the list, \
             or pass --allow-no-root if you have another way in",
            options.server
        ));
    }

    if dry_run {
        println!("would create users {FETCH_USER} and {LOOKUP_USER} if missing");
        println!("would write:");
        for path in FILES {
            let skipped = (path == CA && ca.is_none()) || (path == USER_CA && user_ca.is_none());
            if !skipped {
                println!("  {path}");
            }
        }
        println!("would download the list into {COPY}, check sshd and restart it, start the timer");
        print!("{DROP_IN}:\n{}", drop_in(user_ca.is_some()));
        return Ok(());
    }

    let before = Before::take(host)?;
    let mut restarted = false;
    let result = (|| {
        for user in &before.missing_users {
            host.run(
                "useradd",
                &[
                    "--system",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    user,
                ],
            )?;
        }
        for dir in OWN_DIRS {
            let path = host.path(dir);
            fs::create_dir_all(&path).map_err(|e| format!("{dir}: {e}"))?;
            signed::set_mode(&path, 0o755)?;
        }
        for file in [SERVICE, DROP_IN] {
            let parent = host.path(file);
            let parent = parent.parent().ok_or("no parent directory")?;
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let binary = fs::read(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
        host.write(BINARY, &binary, 0o755)?;
        host.write(CONFIG, installed_config.as_bytes(), 0o644)?;
        host.write(SIGNERS, signers.as_bytes(), 0o644)?;
        match &ca {
            Some(ca) => host.write(CA, ca, 0o644)?,
            None => host.remove(CA)?,
        }
        match &user_ca {
            Some(key) => host.write(USER_CA, format!("{key}\n").as_bytes(), 0o644)?,
            None => host.remove(USER_CA)?,
        }
        host.write(SERVICE, SERVICE_UNIT.as_bytes(), 0o644)?;
        host.write(TIMER, TIMER_UNIT.as_bytes(), 0o644)?;
        let copy = host.path(COPY);
        let copy = copy.to_str().ok_or("path is not UTF-8")?;
        host.run("chown", &["-R", FETCH_USER, copy])?;
        host.run("systemctl", &["daemon-reload"])?;

        // Prove that both users can do their part before sshd depends on them.
        host.run("systemctl", &["start", "gatelord-fetch.service"])?;
        host.run(
            "runuser",
            &["-u", LOOKUP_USER, "--", BINARY, "principals", "root"],
        )?;

        host.write(DROP_IN, drop_in(user_ca.is_some()).as_bytes(), 0o644)?;
        host.sshd("-t")?;
        let effective = host.sshd("-T")?;
        for (name, value) in sshd_settings(user_ca.is_some()) {
            if sshd_value(&effective, name) != Some(value.as_str()) {
                return Err(format!(
                    "sshd does not use `{name} {value}`: another setting comes first, or \
                     sshd_config does not include sshd_config.d"
                ));
            }
        }
        restarted = true;
        host.restart_sshd()?;
        host.run("systemctl", &["enable", "gatelord-fetch.timer"])?;
        host.run("systemctl", &["restart", "gatelord-fetch.timer"])?;
        Ok(())
    })();

    result.map_err(|error: String| {
        let failed = before.restore(host, restarted);
        if failed.is_empty() {
            format!("{error}\nthe previous state was restored")
        } else {
            format!(
                "{error}\nRESTORE INCOMPLETE, check by hand before logging out:\n{}",
                failed.join("\n")
            )
        }
    })
}

pub fn uninstall(host: &Host, dry_run: bool) -> Result<(), String> {
    if !FILES.iter().any(|path| host.path(path).exists()) {
        return Err("gatelord is not installed here".into());
    }
    println!(
        "warning: access that exists only through the list ends now; authorized_keys and other \
         sshd settings (password login too) apply again"
    );
    if dry_run {
        println!("would remove {DROP_IN} and restart sshd, stop the timer, then remove:");
        for path in FILES.iter().chain([&COPY]) {
            println!("  {path}");
        }
        println!("would delete users {FETCH_USER} and {LOOKUP_USER}");
        return Ok(());
    }

    // sshd first: it must stop asking gatelord before gatelord goes away.
    if let Some((content, mode)) = host.read(DROP_IN)? {
        host.remove(DROP_IN)?;
        if let Err(error) = host.restart_sshd() {
            host.write(DROP_IN, &content, mode)?;
            host.restart_sshd()?;
            return Err(format!("{error}\nnothing was removed"));
        }
    }
    if host.path(TIMER).exists() {
        host.run("systemctl", &["disable", "--now", "gatelord-fetch.timer"])?;
    }
    if host.path(SERVICE).exists() {
        host.run("systemctl", &["stop", "gatelord-fetch.service"])?;
    }
    for path in FILES {
        host.remove(path)?;
    }
    host.run("systemctl", &["daemon-reload"])?;
    if host.path(COPY).exists() {
        fs::remove_dir_all(host.path(COPY)).map_err(|e| format!("{COPY}: {e}"))?;
    }
    // A publisher on the same machine keeps its key and output in these.
    for dir in OWN_DIRS.iter().rev() {
        let _ = fs::remove_dir(host.path(dir));
    }
    for user in [FETCH_USER, LOOKUP_USER] {
        if host.user_exists(user) {
            host.run("userdel", &[user])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::{TempDir, keypair};
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    /// A fake machine: remembers the commands, keeps users, and shows the drop-in in `sshd -T`.
    struct Fake {
        dir: TempDir,
        calls: RefCell<Vec<String>>,
        users: RefCell<BTreeSet<String>>,
        /// Commands starting with this fail.
        fail: RefCell<Option<&'static str>>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                dir: TempDir::new(),
                calls: RefCell::default(),
                users: RefCell::default(),
                fail: RefCell::default(),
            }
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            let program = program.rsplit('/').next().unwrap();
            let call = format!("{program} {}", args.join(" "));
            self.calls.borrow_mut().push(call.clone());
            // Fails once, so that the restore can run the same command again.
            if self.fail.borrow().is_some_and(|f| call.starts_with(f)) {
                self.fail.take();
                return Err(format!("{call}: made to fail"));
            }
            let user = args.last().unwrap().to_string();
            match program {
                "useradd" => drop(self.users.borrow_mut().insert(user)),
                "userdel" => drop(self.users.borrow_mut().remove(&user)),
                "getent" if !self.users.borrow().contains(&user) => return Err("no user".into()),
                "sshd" if args == ["-T"] => {
                    let text = fs::read_to_string(self.dir.0.join(&DROP_IN[1..]));
                    let lower = |line: &str| {
                        let (name, value) = line.split_once(' ')?;
                        Some(format!("{} {value}\n", name.to_lowercase()))
                    };
                    return Ok(text.unwrap_or_default().lines().filter_map(lower).collect());
                }
                _ => {}
            }
            Ok(String::new())
        }

        /// Every file under the fake root with its content.
        fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
            fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        walk(&path, out);
                    } else {
                        out.push((path.clone(), fs::read(&path).unwrap()));
                    }
                }
            }
            let mut out = Vec::new();
            walk(&self.dir.0, &mut out);
            out.sort();
            out
        }

        fn ran(&self, start: &str) -> bool {
            self.calls.borrow().iter().any(|c| c.starts_with(start))
        }
    }

    fn options(keys: &TempDir) -> Options {
        keypair(keys, "signer");
        keypair(keys, "userca");
        Options {
            server: "web1".into(),
            url: "https://lists.example".into(),
            signer: keys.path("signer.pub"),
            ca: None,
            user_ca: Some(keys.path("userca.pub")),
            allow_no_root: false,
        }
    }

    fn list_with(rule: &str) -> List {
        list::parse(&format!(
            "[people.carl]\n[people.dana]\nkeys = [\"ssh-ed25519 AAAAB3Nz\"]\n{rule}"
        ))
        .unwrap()
    }

    #[test]
    fn sshd_names_match_in_any_case() {
        for settings in ["TrustedUserCAKeys none\n", "trustedusercakeys none\n"] {
            assert_eq!(sshd_value(settings, "TrustedUserCAKeys"), Some("none"));
        }
        assert_eq!(
            sshd_value("AuthorizedKeysCommandUser x\n", "AuthorizedKeysCommand"),
            None
        );
    }

    #[test]
    fn root_needs_a_way_in() {
        let cert_only = list_with("[web1.root]\nallow = [\"carl\"]\n");
        assert!(root_access(&cert_only, "web1", true));
        assert!(!root_access(&cert_only, "web1", false));
        assert!(!root_access(&cert_only, "web2", true));
        let key = list_with("[web1.root]\nallow = [\"dana\"]\n");
        assert!(root_access(&key, "web1", false));
        assert!(!root_access(
            &list_with("[web1.root]\nallow = []\n"),
            "web1",
            true
        ));
    }

    #[test]
    fn install_checks_first_and_dry_run_changes_nothing() {
        let (fake, keys) = (Fake::new(), TempDir::new());
        let run = |p: &str, a: &[&str]| fake.run(p, a);
        let host = Host {
            root: &fake.dir.0,
            run: &run,
        };
        let mut options = options(&keys);
        let no_root = list_with("[web1.deploy]\nallow = [\"carl\"]\n");

        assert!(
            install(&host, &options, &no_root, false)
                .unwrap_err()
                .contains("root")
        );
        options.allow_no_root = true;
        install(&host, &options, &no_root, true).unwrap();
        assert_eq!(fake.files(), []);
        for call in fake.calls.borrow().iter() {
            assert!(call == "sshd -t" || call == "sshd -T", "{call}");
        }
    }

    #[test]
    fn install_then_uninstall_leaves_nothing() {
        let (fake, keys) = (Fake::new(), TempDir::new());
        let run = |p: &str, a: &[&str]| fake.run(p, a);
        let host = Host {
            root: &fake.dir.0,
            run: &run,
        };
        let options = options(&keys);
        let list = list_with("[web1.root]\nallow = [\"carl\"]\n");

        install(&host, &options, &list, false).unwrap();
        let installed = fake.files();
        assert_eq!(installed.len(), 7, "all files but the CA");
        assert!(fake.ran("systemctl restart ssh"));
        assert!(!fake.ran("systemctl reload"));
        assert_eq!(fake.users.borrow().len(), 2);

        uninstall(&host, true).unwrap();
        assert_eq!(fake.files(), installed);
        uninstall(&host, false).unwrap();
        assert_eq!(fake.files(), []);
        assert!(fake.users.borrow().is_empty());
        assert!(uninstall(&host, false).is_err());
    }

    #[test]
    fn our_own_user_ca_does_not_count_once_it_is_dropped() {
        let (fake, keys) = (Fake::new(), TempDir::new());
        let run = |p: &str, a: &[&str]| fake.run(p, a);
        let host = Host {
            root: &fake.dir.0,
            run: &run,
        };
        let mut options = options(&keys);
        let list = list_with("[web1.root]\nallow = [\"carl\"]\n");
        install(&host, &options, &list, false).unwrap();
        let installed = fake.files();
        options.user_ca = None;
        let error = install(&host, &options, &list, false).unwrap_err();
        assert!(error.contains("root"), "{error}");
        assert_eq!(fake.files(), installed);
    }

    #[test]
    fn uninstall_stops_when_sshd_does_not_restart() {
        let (fake, keys) = (Fake::new(), TempDir::new());
        let run = |p: &str, a: &[&str]| fake.run(p, a);
        let host = Host {
            root: &fake.dir.0,
            run: &run,
        };
        let list = list_with("[web1.root]\nallow = [\"carl\"]\n");
        install(&host, &options(&keys), &list, false).unwrap();
        let installed = fake.files();
        *fake.fail.borrow_mut() = Some("systemctl restart ssh");
        assert!(uninstall(&host, false).is_err());
        assert_eq!(fake.files(), installed);
    }

    #[test]
    fn a_failed_step_restores_the_previous_state() {
        let keys = TempDir::new();
        let options = options(&keys);
        let list = list_with("[web1.root]\nallow = [\"carl\"]\n");
        for fail in [
            "useradd",
            "chown",
            "systemctl start",
            "runuser",
            "systemctl restart ssh",
            "systemctl is-active",
            "systemctl enable",
        ] {
            let fake = Fake::new();
            let run = |p: &str, a: &[&str]| fake.run(p, a);
            let host = Host {
                root: &fake.dir.0,
                run: &run,
            };
            *fake.fail.borrow_mut() = Some(fail);
            let error = install(&host, &options, &list, false).unwrap_err();
            assert!(
                error.contains("previous state was restored"),
                "{fail}: {error}"
            );
            assert_eq!(fake.files(), [], "{fail}");
            assert!(fake.users.borrow().is_empty(), "{fail}");

            // A second install that fails keeps the first one as it was.
            install(&host, &options, &list, false).unwrap();
            let installed = fake.files();
            *fake.fail.borrow_mut() = Some("systemctl daemon-reload");
            install(&host, &options, &list, false).unwrap_err();
            assert_eq!(fake.files(), installed, "{fail}");
            assert_eq!(fake.users.borrow().len(), 2);
        }
    }
}
