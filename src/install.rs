//! `gatelord install` / `uninstall`: set up or remove gatelord on a server.

use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::fetch::{self, Config, Outcome};
use crate::list::{self, List};
use crate::signed;
use crate::sshd;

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
/// The drop-in comes first, so that a restore puts sshd back before anything else.
const FILES: [&str; 8] = [
    DROP_IN, BINARY, CONFIG, SIGNERS, CA, USER_CA, SERVICE, TIMER,
];
/// The copy as it was before an install, next to it in a directory only root can change.
const SAVED_COPY: &str = "/var/lib/gatelord/copy.saved";
const SAVING_COPY: &str = "/var/lib/gatelord/copy.saving";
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
TimeoutStartSec=60
MemoryMax=64M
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

/// For messages, so the reader knows which machine this is.
pub fn hostname(root: &Path) -> String {
    fs::read_to_string(root.join("proc/sys/kernel/hostname")).map_or_else(
        |_| "unknown host name".into(),
        |name| name.trim().to_owned(),
    )
}

pub struct Options {
    pub server: String,
    pub url: String,
    pub signer: PathBuf,
    pub ca: Option<PathBuf>,
    pub user_ca: Option<PathBuf>,
    pub allow_no_root: bool,
    /// Install although Match blocks override what gatelord sets.
    pub allow_match: bool,
    pub replace_user_ca: bool,
    pub replace_ssh_commands: bool,
}

pub fn owner(path: &str) -> Result<u32, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(metadata.uid())
}

pub fn require_root() -> Result<(), String> {
    if owner("/proc/self")? == 0 {
        Ok(())
    } else {
        Err("run as root on this server (with --dry-run too, to read the sshd settings)".into())
    }
}

/// Downloads the list the way the server will, into a temporary directory.
pub fn download_once(options: &Options) -> Result<List, String> {
    let dir = private_temp_dir()?;
    let result = download_into(options, &dir);
    fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    result
}

/// A new directory only we can enter, with a name nobody can guess and take first.
fn private_temp_dir() -> Result<PathBuf, String> {
    let mut random = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    let name = u128::from_ne_bytes(random);
    let dir = std::env::temp_dir().join(format!("gatelord-install-{name:032x}"));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

fn download_into(options: &Options, dir: &Path) -> Result<List, String> {
    let signers = dir.join("allowed_signers");
    let state = dir.join("state");
    fs::write(&signers, signer_file(options)?).map_err(|e| e.to_string())?;
    match fetch::fetch(&config(options, options.ca.clone())?, &signers, &state)? {
        Outcome::Updated(_) => Ok(signed::read_verified(&state.join("current"), &signers)?
            .1
            .list),
        Outcome::Unreachable(why) => Err(format!(
            "cannot download the list from the publisher: {why}"
        )),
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

/// The list section for one account, as it is written in the list file.
fn section(server: &str, account: &str) -> String {
    if server.contains('.') {
        format!("[\"{server}\".{account}]")
    } else {
        format!("[{server}.{account}]")
    }
}

/// One line per account, with names only.
fn allowed_here(list: &List, server: &str) -> String {
    let lines: String = list
        .accounts(server)
        .into_iter()
        .map(|(account, names)| {
            let names = if names.is_empty() {
                "nobody".into()
            } else {
                names.join(", ")
            };
            format!("\n  {account}: {names}")
        })
        .collect();
    if lines.is_empty() {
        let section = section(server, "<account>");
        format!("\n  nobody: the list has no {section} section")
    } else {
        lines
    }
}

/// `--max-filesize` stops a download of unknown size only from curl 8.4 on.
fn check_curl(version: &str) -> Result<(), String> {
    let number = version.split_whitespace().nth(1).and_then(|number| {
        let mut parts = number.split('.').map(|part| part.parse::<u32>().ok());
        Some((parts.next()??, parts.next()??))
    });
    if number.is_some_and(|number| number >= (8, 4)) {
        Ok(())
    } else {
        Err(format!(
            "curl 8.4 or newer is needed, found: {:?}",
            version.lines().next().unwrap_or_default()
        ))
    }
}

/// Ignores SIGHUP and SIGINT, so a lost session cannot stop us halfway. Commands we run
/// inherit this.
pub fn ignore_hangups() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIG_IGN: usize = 1;
    for signum in [1 /* SIGHUP */, 2 /* SIGINT */] {
        // SAFETY: signal(2) from the C library; ignoring a signal runs no code of ours.
        unsafe { signal(signum, SIG_IGN) };
    }
}

/// The sshd settings gatelord needs, as `(name in sshd -T, value)`.
fn sshd_settings(user_ca: bool) -> Vec<(&'static str, String)> {
    let mut settings = vec![
        (
            "AuthorizedPrincipalsCommand",
            format!("{BINARY} principals %u"),
        ),
        ("AuthorizedPrincipalsCommandUser", LOOKUP_USER.into()),
        // A principals file would be accepted as well as the command, past the list.
        ("AuthorizedPrincipalsFile", "none".into()),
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

    /// `start` or `restart`, past systemd's start limit: several runs in a row would hit it and
    /// leave the unit stopped. Not switched off in our unit files, because a restore can put back
    /// older ones, and sshd's unit is not ours.
    fn start_unit(&self, verb: &str, unit: &str) -> Result<(), String> {
        // Ignored: it fails for a unit not loaded yet, and the start reports real trouble.
        let _ = self.run("systemctl", &["reset-failed", unit]);
        self.run("systemctl", &[verb, unit]).map(drop)
    }

    /// Restart, not reload: a reload kills sshd where `ssh.socket` is on too (Debian 13 template).
    fn restart_sshd(&self) -> Result<(), String> {
        let unit = self.ssh_unit();
        // A stopped unit takes /run/sshd with it, and `sshd -t` then fails on a good config.
        // With nothing running there is nothing to protect, so the restart still tries.
        if let Err(error) = self.sshd("-t")
            && self.run("systemctl", &["is-active", unit]).is_ok()
        {
            return Err(error);
        }
        self.start_unit("restart", unit)?;
        self.run("systemctl", &["is-active", unit])?;
        Ok(())
    }

    /// Would sshd still let root in with what the list or `keys` offer?
    fn root_may_log_in(&self, settings: &str) -> Result<(), String> {
        let groups = self.run("id", &["-Gn", "root"])?;
        sshd::root_may_log_in(settings, &groups.split_whitespace().collect::<Vec<_>>())
    }

    /// A plain key in root's `authorized_keys`: a way in that does not depend on gatelord.
    fn root_has_own_key(&self, settings: &str) -> Result<bool, String> {
        if self.root_may_log_in(settings).is_err() {
            return Ok(false);
        }
        let files = sshd::value(settings, "AuthorizedKeysFile")
            .unwrap_or(".ssh/authorized_keys .ssh/authorized_keys2");
        for file in files.split_whitespace().filter(|&file| file != "none") {
            let file = file.replace("%h", "/root").replace("%u", "root");
            let file = Path::new("/root").join(file);
            let Some(file) = file.to_str() else { continue };
            let Some((content, _)) = self.read(file)? else {
                continue;
            };
            for line in String::from_utf8_lossy(&content).lines() {
                // Lines with options are not counted: they may limit what the key can do.
                if let Ok(key) = list::public_key(line, file)
                    && signed::valid_key(&key)?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Does the file at `path` hold nothing but `key`?
    fn holds_only_key(&self, path: &str, key: &str) -> Result<bool, String> {
        let Some((content, _)) = self.read(path)? else {
            return Ok(false);
        };
        let text = String::from_utf8_lossy(&content);
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        Ok(lines.all(|line| list::public_key(line, path).is_ok_and(|other| other == key)))
    }

    /// Keeps the copy, with its serial floor, for a restore.
    fn save_copy(&self) -> Result<(), String> {
        if !self.path(COPY).exists() {
            return Ok(());
        }
        let (from, to) = (self.path(COPY), self.path(SAVING_COPY));
        let (Some(from), Some(to)) = (from.to_str(), to.to_str()) else {
            return Err("path is not UTF-8".into());
        };
        // -a: this user's symlinks are copied, never followed as root.
        self.run("cp", &["-a", from, to])?;
        fs::rename(self.path(SAVING_COPY), self.path(SAVED_COPY))
            .map_err(|e| format!("{SAVED_COPY}: {e}"))
    }

    fn remove_tree(&self, path: &str) -> Result<(), String> {
        match fs::remove_dir_all(self.path(path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {e}")),
            _ => Ok(()),
        }
    }

    fn user_exists(&self, user: &str) -> bool {
        self.run("getent", &["passwd", user]).is_ok()
    }

    /// Replaces the file in one step.
    fn write(&self, path: &str, content: &[u8], mode: u32) -> Result<(), String> {
        let path = self.path(path);
        let new = path.with_added_extension("new");
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut file = File::create(&new).map_err(error)?;
        file.write_all(content).map_err(error)?;
        signed::set_mode(&new, mode)?;
        // On disk before the rename, or a crash can leave an empty file under the real name.
        file.sync_all().map_err(error)?;
        fs::rename(&new, &path).map_err(error)?;
        let parent = path.parent().ok_or("no parent directory")?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(error)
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

    fn content(&self, path: &str) -> Option<&[u8]> {
        let (_, old) = self.files.iter().find(|(p, _)| *p == path)?;
        old.as_ref().map(|(content, _)| content.as_slice())
    }

    fn had(&self, path: &str) -> bool {
        self.content(path).is_some()
    }

    /// Tries every step and returns what failed.
    fn restore(&self, host: &Host, restart: bool) -> Vec<String> {
        let mut failed = Vec::new();
        let mut note = |result: Result<(), String>| failed.extend(result.err());
        let run = |program: &str, args: &[&str]| host.run(program, args).map(drop);
        let put_back = |path: &str, old: &Option<Saved>| match old {
            Some((content, mode)) => host.write(path, content, *mode),
            None => host.remove(path),
        };
        let (drop_in, others): (Vec<_>, Vec<_>) =
            self.files.iter().partition(|(path, _)| *path == DROP_IN);
        for (path, old) in drop_in {
            note(put_back(path, old));
        }
        // The timer must not fetch while the files and the copy go back.
        if host.path(TIMER).exists() {
            if self.had(TIMER) {
                note(run(
                    "systemctl",
                    &["stop", "gatelord-fetch.timer", "gatelord-fetch.service"],
                ));
            } else {
                note(run(
                    "systemctl",
                    &["disable", "--now", "gatelord-fetch.timer"],
                ));
            }
        }
        for (path, old) in others {
            note(put_back(path, old));
        }
        if host.path(SAVED_COPY).exists() {
            note(host.remove_tree(COPY).and_then(|()| {
                fs::rename(host.path(SAVED_COPY), host.path(COPY))
                    .map_err(|e| format!("{SAVED_COPY}: {e}"))
            }));
        }
        note(host.remove_tree(SAVING_COPY));
        note(run("systemctl", &["daemon-reload"]));
        if restart {
            note(host.restart_sshd());
        }
        if self.had(TIMER) {
            note(host.start_unit("start", "gatelord-fetch.timer"));
        }
        if self.missing_dirs.contains(&COPY) {
            note(host.remove_tree(COPY));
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

    check_curl(&host.run("/usr/bin/curl", &["--version"])?)?;
    host.sshd("-t").map_err(|e| {
        format!("sshd settings on this machine are already broken, fix them first: {e}")
    })?;
    let settings = host.sshd("-T")?;
    let overriding = sshd::overriding_match_lines(host.root)?;
    if !options.allow_match && !overriding.is_empty() {
        return Err(format!(
            "these Match blocks in this machine's sshd settings override what gatelord sets, and \
             `sshd -T` does not show it:\n{}\nremove them, or pass --allow-match",
            overriding.join("\n")
        ));
    }
    // Our own file does not count: without --user-ca it is removed below.
    let other_ca = sshd::value(&settings, "TrustedUserCAKeys")
        .filter(|&value| value != "none" && value != USER_CA);
    if let (Some(path), Some(key)) = (other_ca, &user_ca)
        && !options.replace_user_ca
        && !host.holds_only_key(path, key)?
    {
        return Err(format!(
            "sshd on this machine already trusts other user CA keys ({path}), which --user-ca \
             would replace. Pass --replace-user-ca if that is what you want"
        ));
    }
    // Our drop-in comes first, so a command set elsewhere would silently stop being asked.
    let other_commands: Vec<String> = sshd_settings(false)
        .into_iter()
        .filter(|(name, _)| name.ends_with("Command"))
        .filter_map(|(name, ours)| {
            let value = sshd::value(&settings, name)?;
            (value != "none" && value != ours).then(|| format!("{name} {value}"))
        })
        .collect();
    if !other_commands.is_empty() {
        let found = other_commands.join("\n");
        if !options.replace_ssh_commands {
            return Err(format!(
                "sshd on this machine already has commands that gatelord would replace, ending the \
                 logins they allow:\n{found}\nPass --replace-ssh-commands if that is what you want"
            ));
        }
        println!("note: these sshd settings are replaced:\n{found}");
    }
    if !options.allow_no_root {
        let trusts_user_ca = user_ca.is_some() || other_ca.is_some();
        if !root_access(list, &options.server, trusts_user_ca) {
            return Err(format!(
                "the list gives no certificate or key access to root on server {:?}. On the \
                 publisher, allow an entity in {} in the list file and run `gatelord publish`; or \
                 pass --allow-no-root if you have another way into this machine",
                options.server,
                section(&options.server, "root")
            ));
        }
        host.root_may_log_in(&settings).map_err(|why| {
            format!(
                "{why} on this machine: the list would not get you into root. Fix this \
                 machine's sshd settings, or pass --allow-no-root"
            )
        })?;
    }
    if let Some(file) = sshd::value(&settings, "AuthorizedPrincipalsFile")
        && file != "none"
    {
        println!(
            "note: `AuthorizedPrincipalsFile {file}` is overridden with `none`, \
             only the list counts for certificates"
        );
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
        println!(
            "The list allows on this server:{}",
            allowed_here(list, &options.server)
        );
        println!(
            "Dry run: nothing was changed on this machine ({}).",
            hostname(host.root)
        );
        return Ok(());
    }

    let before = Before::take(host)?;
    // Left over from an install that was killed.
    host.remove_tree(SAVING_COPY)?;
    host.remove_tree(SAVED_COPY)?;
    // Another signing key starts over: the old copy and its serial must not count.
    let new_signer = before
        .content(SIGNERS)
        .is_none_or(|old| old != signers.as_bytes());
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
        if before.had(TIMER) {
            host.run(
                "systemctl",
                &["stop", "gatelord-fetch.timer", "gatelord-fetch.service"],
            )?;
        }
        host.save_copy()?;
        if new_signer {
            host.remove_tree(COPY)?;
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
        // The service succeeds when the server is unreachable, so ask for a real download first.
        host.run(
            "runuser",
            &["-u", FETCH_USER, "--", BINARY, "fetch", "--require"],
        )?;
        host.start_unit("start", "gatelord-fetch.service")?;
        host.run(
            "runuser",
            &["-u", LOOKUP_USER, "--", BINARY, "principals", "root"],
        )?;

        host.write(DROP_IN, drop_in(user_ca.is_some()).as_bytes(), 0o644)?;
        host.sshd("-t")?;
        let effective = host.sshd("-T")?;
        for (name, value) in sshd_settings(user_ca.is_some()) {
            if sshd::value(&effective, name) != Some(value.as_str()) {
                return Err(format!(
                    "sshd does not use `{name} {value}`: another setting comes first, or \
                     sshd_config does not include sshd_config.d"
                ));
            }
        }
        restarted = true;
        host.restart_sshd()?;
        host.run("systemctl", &["enable", "gatelord-fetch.timer"])?;
        host.start_unit("restart", "gatelord-fetch.timer")?;
        Ok(())
    })();

    if result.is_ok() {
        host.remove_tree(SAVED_COPY)?;
        println!("{}", summary(host, &options.server, list, &before));
    }
    result.map_err(|error: String| {
        let failed = before.restore(host, restarted);
        report(
            &error,
            &failed,
            "the previous state was restored on this machine",
        )
    })
}

/// What a successful install did, for the person who ran it.
fn summary(host: &Host, server: &str, list: &List, before: &Before) -> String {
    let mut text = format!(
        "Done. This machine ({}) is now server \"{server}\". No other machine was changed.\n\
         Changed on this machine:\n",
        hostname(host.root)
    );
    for path in FILES {
        if host.path(path).exists() {
            text.push_str(&format!("  wrote {path}\n"));
        } else if before.had(path) {
            text.push_str(&format!("  removed {path}\n"));
        }
    }
    let users = if before.missing_users.is_empty() {
        format!("{FETCH_USER} and {LOOKUP_USER} were already there")
    } else {
        format!("created {}", before.missing_users.join(" and "))
    };
    text.push_str(&format!(
        "  list copy in {COPY}\n\
         \x20 users: {users}\n\
         \x20 sshd: restarted; password and keyboard-interactive login are off\n\
         \x20 gatelord-fetch.timer: downloads the list every 30 seconds\n\
         The list allows on this server:{}\n\
         authorized_keys files still work.\n\
         Keep this session open and test a login from another terminal.\n\
         To remove, on this machine: {BINARY} uninstall",
        allowed_here(list, server)
    ));
    text
}

/// The error that stopped us, and whether putting things back worked.
fn report(error: &str, failed: &[String], restored: &str) -> String {
    if failed.is_empty() {
        format!("{error}\n{restored}")
    } else {
        format!(
            "{error}\nRESTORE INCOMPLETE on this machine, check by hand before logging out:\n{}",
            failed.join("\n")
        )
    }
}

pub fn uninstall(host: &Host, dry_run: bool, allow_no_root: bool) -> Result<(), String> {
    if !FILES.iter().any(|path| host.path(path).exists()) {
        return Err(
            "gatelord is not installed on this machine (uninstall runs on a server)".into(),
        );
    }
    // Without the drop-in sshd does not ask gatelord, so removing it takes nothing away.
    if !allow_no_root && host.path(DROP_IN).exists() && !host.root_has_own_key(&host.sshd("-T")?)? {
        return Err(
            "no key of its own lets root in on this machine (authorized_keys), so uninstalling \
             may lock you out. Fix that on this machine, or pass --allow-no-root if you have \
             another way in"
                .into(),
        );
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
        println!(
            "Dry run: nothing was changed on this machine ({}).",
            hostname(host.root)
        );
        return Ok(());
    }

    // sshd first: it must stop asking gatelord before gatelord goes away.
    let mut sshd = "sshd had no gatelord setting";
    if let Some((content, mode)) = host.read(DROP_IN)? {
        host.remove(DROP_IN)?;
        if let Err(error) = host.restart_sshd() {
            // The restart runs even if the write failed, or sshd could stay stopped.
            let failed: Vec<String> = [host.write(DROP_IN, &content, mode), host.restart_sshd()]
                .into_iter()
                .filter_map(Result::err)
                .collect();
            return Err(report(&error, &failed, "nothing was removed"));
        }
        sshd = "sshd restarted";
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
    for dir in [COPY, SAVED_COPY, SAVING_COPY] {
        host.remove_tree(dir)?;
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
    println!(
        "Done. Removed gatelord from this machine ({}): {sshd}; its files, timer and users are \
         gone. authorized_keys files still work. Keep this session open and test a login from \
         another terminal. The publisher was not changed.",
        hostname(host.root)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::{TempDir, keypair};
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    /// A fake machine: remembers the commands, keeps users, and shows the drop-in in `sshd -T`.
    struct Fake {
        dir: TempDir,
        calls: RefCell<Vec<String>>,
        users: RefCell<BTreeSet<String>>,
        /// Commands starting with this fail.
        fail: RefCell<Option<&'static str>>,
        /// sshd settings that exist besides our drop-in, as `sshd -T` prints them.
        settings: RefCell<String>,
        /// sshd is stopped, and `/run/sshd` went with it.
        down: Cell<bool>,
        /// Starts of each unit since its last `reset-failed`.
        starts: RefCell<BTreeMap<String, u32>>,
        /// `sshd -t` fails while our drop-in is absent.
        broken_without_drop_in: Cell<bool>,
        /// A failed restart also leaves the drop-in impossible to write.
        block_drop_in: Cell<bool>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                dir: TempDir::new(),
                calls: RefCell::default(),
                users: RefCell::default(),
                fail: RefCell::default(),
                settings: RefCell::default(),
                down: Cell::default(),
                starts: RefCell::default(),
                broken_without_drop_in: Cell::default(),
                block_drop_in: Cell::default(),
            }
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            let program = program.rsplit('/').next().unwrap();
            let call = format!("{program} {}", args.join(" "));
            self.calls.borrow_mut().push(call.clone());
            // Fails once, so that the restore can run the same command again.
            if self.fail.borrow().is_some_and(|f| call.starts_with(f)) {
                self.fail.take();
                if call.starts_with("systemctl restart ssh") {
                    self.down.set(true);
                    if self.block_drop_in.get() {
                        let new = self.dir.0.join(&DROP_IN[1..]).with_added_extension("new");
                        fs::create_dir_all(new).unwrap();
                    }
                }
                return Err(format!("{call}: made to fail"));
            }
            let user = args.last().unwrap().to_string();
            let unit_is = |verb| program == "systemctl" && args == [verb, "ssh"];
            if let ("systemctl", [verb, unit]) = (program, args) {
                let mut starts = self.starts.borrow_mut();
                if *verb == "reset-failed" {
                    // Fails for a unit systemd has not loaded.
                    starts.remove(*unit).ok_or("unit not loaded")?;
                }
                // As on Debian 13: StartLimitBurst=5, and the unit stays stopped.
                if ["start", "restart"].contains(verb) {
                    let count = starts.entry(unit.to_string()).or_default();
                    *count += 1;
                    let hit = *count > 5;
                    if *unit == "ssh" {
                        self.down.set(hit);
                    }
                    if hit {
                        return Err(format!("{unit}: start request repeated too quickly"));
                    }
                }
            }
            if unit_is("is-active") && self.down.get() {
                return Err("inactive".into());
            }
            if program == "sshd" {
                if self.down.get() {
                    return Err("Missing privilege separation directory: /run/sshd".into());
                }
                let drop_in = self.dir.0.join(&DROP_IN[1..]);
                if self.broken_without_drop_in.get() && !drop_in.exists() {
                    return Err("bad configuration".into());
                }
            }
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
                    let ours: String = text.unwrap_or_default().lines().filter_map(lower).collect();
                    return Ok(ours + &self.settings.borrow());
                }
                "curl" => return Ok("curl 8.4.0 (test)\n".into()),
                "id" => return Ok("root\n".into()),
                "cp" => {
                    let status = Command::new("cp").args(args).status().unwrap();
                    assert!(status.success());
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

        fn count(&self, call: &str) -> usize {
            self.calls.borrow().iter().filter(|c| *c == call).count()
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
            allow_match: false,
            replace_user_ca: false,
            replace_ssh_commands: false,
        }
    }

    fn list_with(rule: &str) -> List {
        list::parse(&format!(
            "[entity.carl]\n[entity.dana]\nkeys = [\"ssh-ed25519 AAAAB3Nz\"]\n{rule}"
        ))
        .unwrap()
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
            let read_only = ["sshd -t", "sshd -T", "curl --version", "id -Gn root"];
            assert!(read_only.contains(&call.as_str()), "{call}");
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

        uninstall(&host, true, true).unwrap();
        assert_eq!(fake.files(), installed);
        uninstall(&host, false, true).unwrap();
        assert_eq!(fake.files(), []);
        assert!(fake.users.borrow().is_empty());
        assert!(uninstall(&host, false, true).is_err());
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
        assert!(uninstall(&host, false, true).is_err());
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

    /// Runs `test` with a fake machine, its host, install options and a list giving carl root.
    fn on_fake(test: impl FnOnce(&Fake, &Host, Options, &List, &TempDir)) {
        let (fake, keys) = (Fake::new(), TempDir::new());
        let run = |p: &str, a: &[&str]| fake.run(p, a);
        let host = Host {
            root: &fake.dir.0,
            run: &run,
        };
        let list = list_with("[web1.root]\nallow = [\"carl\"]\n");
        test(&fake, &host, options(&keys), &list, &keys);
    }

    fn put(fake: &Fake, path: &str, text: &str) {
        let path = fake.dir.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn an_existing_principals_file_is_switched_off() {
        on_fake(|fake, host, options, list, _| {
            *fake.settings.borrow_mut() = "authorizedprincipalsfile /etc/ssh/p/%u\n".into();
            install(host, &options, list, false).unwrap();
            let drop_in = fs::read_to_string(host.path(DROP_IN)).unwrap();
            assert!(
                drop_in.contains("AuthorizedPrincipalsFile none\n"),
                "{drop_in}"
            );
        });
    }

    #[test]
    fn match_blocks_that_override_us_need_a_flag() {
        on_fake(|fake, host, mut options, list, _| {
            put(
                fake,
                "etc/ssh/sshd_config",
                "Include conf.d/*.conf\nPort 22\n",
            );
            put(
                fake,
                "etc/ssh/conf.d/a.conf",
                "  \"match\" User x\n\tPasswordAuthentication=yes\n",
            );
            let before = fake.files();
            let error = install(host, &options, list, false).unwrap_err();
            assert!(error.contains("a.conf:2"), "{error}");
            assert_eq!(fake.files(), before);
            options.allow_match = true;
            install(host, &options, list, false).unwrap();
        });
    }

    #[test]
    fn root_lockout_settings_are_seen() {
        for blocking in [
            "permitrootlogin no\n",
            "permitrootlogin forced-commands-only\n",
            "pubkeyauthentication no\n",
            "allowusers admin\n",
            "allowusers root@10.0.0.1\n",
            "denyusers admin\ndenyusers ro?t\n",
            "allowgroups wheel\n",
            "denygroups r*\n",
        ] {
            on_fake(|fake, host, options, list, _| {
                *fake.settings.borrow_mut() = blocking.into();
                let error = install(host, &options, list, false).unwrap_err();
                assert!(error.contains("root"), "{blocking}: {error}");
                assert_eq!(fake.files(), [], "{blocking}");
            });
        }
        on_fake(|fake, host, options, list, _| {
            *fake.settings.borrow_mut() =
                "permitrootlogin without-password\nallowusers a\nallowusers ro*\nallowgroups root\n".into();
            install(host, &options, list, false).unwrap();
        });
    }

    #[test]
    fn another_user_ca_is_not_replaced_unasked() {
        on_fake(|fake, host, mut options, list, keys| {
            put(
                fake,
                "etc/ssh/old_ca.pub",
                &format!("{}\n", keypair(keys, "oldca")),
            );
            *fake.settings.borrow_mut() = "trustedusercakeys /etc/ssh/old_ca.pub\n".into();
            let error = install(host, &options, list, false).unwrap_err();
            assert!(error.contains("--replace-user-ca"), "{error}");
            options.replace_user_ca = true;
            install(host, &options, list, false).unwrap();
        });
        on_fake(|fake, host, options, list, keys| {
            let same = fs::read_to_string(keys.path("userca.pub")).unwrap();
            put(fake, "etc/ssh/old_ca.pub", &same);
            *fake.settings.borrow_mut() = "trustedusercakeys /etc/ssh/old_ca.pub\n".into();
            install(host, &options, list, false).unwrap();
        });
    }

    #[test]
    fn other_ssh_commands_are_not_replaced_unasked() {
        for name in ["AuthorizedKeysCommand", "authorizedprincipalscommand"] {
            on_fake(|fake, host, mut options, list, _| {
                *fake.settings.borrow_mut() = format!("{name} /usr/bin/other %u\n");
                for dry_run in [true, false] {
                    let error = install(host, &options, list, dry_run).unwrap_err();
                    assert!(error.contains("/usr/bin/other %u"), "{error}");
                    assert!(error.contains("--replace-ssh-commands"), "{error}");
                    assert_eq!(fake.files(), []);
                }
                options.replace_ssh_commands = true;
                install(host, &options, list, false).unwrap();
                // Over our own settings, which sshd reads first, no flag is needed.
                options.replace_ssh_commands = false;
                install(host, &options, list, false).unwrap();
            });
        }
        on_fake(|fake, host, options, list, _| {
            *fake.settings.borrow_mut() = "authorizedkeyscommand none\n".into();
            install(host, &options, list, false).unwrap();
        });
    }

    #[test]
    fn the_summary_names_who_the_list_lets_in_here() {
        let list = list_with("[web1.root]\nallow = [\"dana\", \"carl\"]\n[web1.git]\nallow = []\n");
        assert_eq!(
            allowed_here(&list, "web1"),
            "\n  git: nobody\n  root: carl, dana"
        );
        let none = allowed_here(&list, "web2");
        assert!(none.contains("no [web2.<account>] section"), "{none}");
    }

    #[test]
    fn old_curl_is_refused() {
        assert!(check_curl("curl 8.4.0 (x)").is_ok());
        assert!(check_curl("curl 10.0.0 (x)").is_ok());
        assert!(check_curl("curl 8.3.9 (x)").is_err());
        assert!(check_curl("curl 7.88.1 (x)").is_err());
        assert!(check_curl("something else").is_err());
    }

    #[test]
    fn uninstall_keeps_a_way_into_root() {
        on_fake(|fake, host, options, list, keys| {
            install(host, &options, list, false).unwrap();
            let installed = fake.files();
            for dry_run in [true, false] {
                let error = uninstall(host, dry_run, false).unwrap_err();
                assert!(error.contains("--allow-no-root"), "{error}");
                assert_eq!(fake.files(), installed);
            }
            let key = keypair(keys, "mine");
            put(
                fake,
                "root/.ssh/authorized_keys",
                "command=\"true\" ssh-ed25519 AAAAB3Nz\nssh-ed25519 AAAAB3Nz\n",
            );
            assert!(uninstall(host, false, false).is_err(), "no usable key");
            put(
                fake,
                "root/.ssh/authorized_keys",
                &format!("# x\n{key} me\n"),
            );
            *fake.settings.borrow_mut() = "authorizedkeysfile .ssh/authorized_keys\n".into();
            uninstall(host, false, false).unwrap();
        });
    }

    fn copy_of(host: &Host) -> Option<String> {
        fs::read_to_string(host.path(COPY).join("current/list")).ok()
    }

    /// What a fetch leaves behind.
    fn put_copy(host: &Host, keys: &TempDir, serial: u64) {
        let text = format!("serial = {serial}\nissued = 1\n[web1.root]\nallow = []\n");
        crate::signed::testing::put_signed(&host.path(COPY), &keys.path("signer"), &text);
    }

    #[test]
    fn a_new_signer_drops_the_copy_and_a_rollback_brings_it_back() {
        on_fake(|fake, host, mut options, list, keys| {
            install(host, &options, list, false).unwrap();
            put_copy(host, keys, 7);
            install(host, &options, list, false).unwrap();
            assert!(
                copy_of(host).is_some(),
                "same signer keeps the serial floor"
            );

            keypair(keys, "signer2");
            options.signer = keys.path("signer2.pub");
            *fake.fail.borrow_mut() = Some("systemctl enable");
            install(host, &options, list, false).unwrap_err();
            assert!(copy_of(host).unwrap().contains("serial = 7"));

            install(host, &options, list, false).unwrap();
            assert_eq!(copy_of(host), None);
            uninstall(host, false, true).unwrap();
            assert_eq!(fake.files(), []);
        });
    }

    #[test]
    fn a_failed_install_puts_the_copy_back() {
        on_fake(|fake, host, options, list, keys| {
            install(host, &options, list, false).unwrap();
            put_copy(host, keys, 7);
            let installed = fake.files();
            *fake.fail.borrow_mut() = Some("systemctl enable");
            // The new fetch stored a later list before the failure.
            let later = |p: &str, a: &[&str]| {
                if a.contains(&"gatelord-fetch.service") && a.contains(&"start") {
                    put_copy(host, keys, 99);
                }
                fake.run(p, a)
            };
            let failing = Host {
                root: host.root,
                run: &later,
            };
            install(&failing, &options, list, false).unwrap_err();
            assert_eq!(fake.files(), installed);
        });
    }

    #[test]
    fn install_proves_that_the_fetch_user_can_download() {
        on_fake(|fake, host, options, list, _| {
            install(host, &options, list, false).unwrap();
            assert!(fake.ran(&format!(
                "runuser -u {FETCH_USER} -- {BINARY} fetch --require"
            )));
        });
    }

    #[test]
    fn many_installs_in_a_row_stay_under_the_start_limit() {
        on_fake(|fake, host, options, list, _| {
            for _ in 0..7 {
                install(host, &options, list, false).unwrap();
            }
            uninstall(host, false, true).unwrap();
            assert!(!fake.down.get());
        });
    }

    #[test]
    fn many_rollbacks_in_a_row_leave_the_timer_running() {
        on_fake(|fake, host, options, list, _| {
            install(host, &options, list, false).unwrap();
            for _ in 0..7 {
                *fake.fail.borrow_mut() = Some("systemctl enable");
                let error = install(host, &options, list, false).unwrap_err();
                assert!(error.contains("previous state was restored"), "{error}");
            }
        });
    }

    #[test]
    fn a_rollback_starts_a_stopped_sshd() {
        on_fake(|fake, host, options, list, _| {
            *fake.fail.borrow_mut() = Some("systemctl restart ssh");
            let error = install(host, &options, list, false).unwrap_err();
            assert!(error.contains("previous state was restored"), "{error}");
            assert!(!fake.down.get());
        });
    }

    #[test]
    fn uninstall_starts_a_stopped_sshd_again() {
        for block_drop_in in [false, true] {
            on_fake(|fake, host, options, list, _| {
                install(host, &options, list, false).unwrap();
                fake.block_drop_in.set(block_drop_in);
                *fake.fail.borrow_mut() = Some("systemctl restart ssh");
                let error = uninstall(host, false, true).unwrap_err();
                assert!(!fake.down.get(), "{error}");
                let expected = if block_drop_in {
                    "RESTORE INCOMPLETE"
                } else {
                    "nothing was removed"
                };
                assert!(error.contains(expected), "{error}");
                assert!(host.path(BINARY).exists());
            });
        }
    }

    #[test]
    fn a_running_sshd_is_not_restarted_into_a_broken_config() {
        on_fake(|fake, host, options, list, _| {
            install(host, &options, list, false).unwrap();
            let before = fake.count("systemctl restart ssh");
            fake.broken_without_drop_in.set(true);
            uninstall(host, false, true).unwrap_err();
            // Only the restart with the drop-in back.
            assert_eq!(fake.count("systemctl restart ssh"), before + 1);
        });
    }

    #[test]
    fn units_have_limits() {
        assert!(SERVICE_UNIT.contains("\nTimeoutStartSec=60\n"));
        assert!(SERVICE_UNIT.contains("\nMemoryMax=64M\n"));
    }

    #[test]
    fn temporary_directories_are_private_and_unpredictable() {
        let (a, b) = (private_temp_dir().unwrap(), private_temp_dir().unwrap());
        assert_ne!(a, b);
        assert_eq!(
            fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::remove_dir(a).unwrap();
        fs::remove_dir(b).unwrap();
    }

    #[test]
    fn a_hangup_does_not_stop_us() {
        ignore_hangups();
        for signal in ["-HUP", "-INT"] {
            let id = std::process::id().to_string();
            assert!(
                Command::new("kill")
                    .args([signal, &id])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
