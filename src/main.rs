mod fetch;
mod install;
mod list;
mod lookup;
mod publish;
mod signed;
mod sshd;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use install::{CONFIG, COPY, Host, SIGNERS};
use lookup::Kind;

const USAGE: &str = "usage:
  gatelord check <file>
  gatelord publish [--resign] [--list <file>] [--key <file>] [--out <dir>]
  gatelord fetch [--require]
  gatelord principals <account>
  gatelord keys <account>
  gatelord install --server <name> --url https://... --signer <list_key.pub>
                   [--ca <file>] [--user-ca <file>] [--replace-user-ca]
                   [--replace-ssh-commands] [--allow-no-root] [--allow-match] [--dry-run]
  gatelord uninstall [--allow-no-root] [--dry-run]
  gatelord --help | -h
  gatelord --version | -V";

const PUBLISH_LIST: &str = "/etc/gatelord/list.toml";
const PUBLISH_KEY: &str = "/etc/gatelord/list_key";
const PUBLISH_OUT: &str = "/var/lib/gatelord/public";
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.split_first() {
        Some((&("--help" | "-h"), [])) => {
            println!("{USAGE}");
            Ok(())
        }
        Some((&("--version" | "-V"), [])) => {
            println!("gatelord {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some((&"check", [file])) => check(Path::new(file)),
        Some((&"publish", options)) => publish(options),
        Some((&"fetch", [])) => fetch(false),
        Some((&"fetch", ["--require"])) => fetch(true),
        Some((&"principals", [account])) => lookup(Kind::Principals, account),
        Some((&"keys", [account])) => lookup(Kind::Keys, account),
        Some((&"install", options)) => install(options),
        Some((&"uninstall", options)) => uninstall(options),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("gatelord: {message}");
            ExitCode::FAILURE
        }
    }
}

fn check(file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    list::parse(&text)
        .and_then(|list| list.check_keys())
        .and_then(|()| {
            let now = signed::now();
            list::parse_signed(&publish::signed_text(now, now, &text)).map(drop)
        })
        .map_err(|e| format!("{}: {e}", file.display()))?;
    println!("{}: ok", file.display());
    Ok(())
}

fn publish(options: &[&str]) -> Result<(), String> {
    let (mut list, mut key, mut out) = (PUBLISH_LIST, PUBLISH_KEY, PUBLISH_OUT);
    let mut resign = false;
    let mut options = options.iter();
    while let Some(&option) = options.next() {
        let target = match option {
            "--resign" => {
                resign = true;
                continue;
            }
            "--list" => &mut list,
            "--key" => &mut key,
            "--out" => &mut out,
            _ => return Err(USAGE.into()),
        };
        *target = options.next().ok_or(USAGE)?;
    }
    let serial = publish::publish(Path::new(list), Path::new(key), Path::new(out), resign)?;
    println!("gatelord: published list number {serial}");
    Ok(())
}

fn fetch(require: bool) -> Result<(), String> {
    // A run as another user would leave files the service cannot replace.
    if install::owner("/proc/self")? != install::owner(COPY)? {
        return Err("run it as: systemctl start gatelord-fetch.service".into());
    }
    let config = fetch::Config::read(Path::new(CONFIG))?;
    let mut outcome = fetch::fetch(&config, Path::new(SIGNERS), Path::new(COPY))
        .map_err(|e| format!("download rejected, keeping the last copy: {e}"))?;
    if require {
        outcome = outcome.require()?;
    }
    match outcome {
        fetch::Outcome::Updated(serial) => println!("gatelord: list updated to number {serial}"),
        fetch::Outcome::Unchanged => {}
        fetch::Outcome::Unreachable(why) => {
            println!("gatelord: server unreachable, keeping the last copy: {why}");
        }
    }
    Ok(())
}

fn lookup(kind: Kind, account: &str) -> Result<(), String> {
    let config = fetch::Config::read(Path::new(CONFIG))?;
    let lines = lookup::lookup(
        kind,
        account,
        &config.server,
        Path::new(SIGNERS),
        Path::new(COPY),
    )?;
    std::io::stdout()
        .write_all(lines.as_bytes())
        .map_err(|e| e.to_string())
}

fn install(args: &[&str]) -> Result<(), String> {
    let (mut server, mut url, mut signer, mut ca, mut user_ca) = (None, None, None, None, None);
    let (mut allow_no_root, mut dry_run) = (false, false);
    let (mut allow_match, mut replace_user_ca) = (false, false);
    let mut replace_ssh_commands = false;
    let mut args = args.iter();
    while let Some(&option) = args.next() {
        let target = match option {
            "--allow-no-root" => {
                allow_no_root = true;
                continue;
            }
            "--allow-match" => {
                allow_match = true;
                continue;
            }
            "--replace-user-ca" => {
                replace_user_ca = true;
                continue;
            }
            "--replace-ssh-commands" => {
                replace_ssh_commands = true;
                continue;
            }
            "--dry-run" => {
                dry_run = true;
                continue;
            }
            "--server" => &mut server,
            "--url" => &mut url,
            "--signer" => &mut signer,
            "--ca" => &mut ca,
            "--user-ca" => &mut user_ca,
            _ => return Err(USAGE.into()),
        };
        *target = Some(*args.next().ok_or(USAGE)?);
    }
    let options = install::Options {
        server: server.ok_or(USAGE)?.into(),
        url: url.ok_or(USAGE)?.into(),
        signer: signer.ok_or(USAGE)?.into(),
        ca: ca.map(Into::into),
        user_ca: user_ca.map(Into::into),
        allow_no_root,
        allow_match,
        replace_user_ca,
        replace_ssh_commands,
    };
    install::require_root()?;
    let list = install::download_once(&options)?;
    let host = Host {
        root: Path::new("/"),
        run: &install::run_command,
    };
    if !dry_run {
        install::ignore_hangups();
    }
    install::install(&host, &options, &list, dry_run)
}

fn uninstall(args: &[&str]) -> Result<(), String> {
    let (mut allow_no_root, mut dry_run) = (false, false);
    for &option in args {
        match option {
            "--allow-no-root" => allow_no_root = true,
            "--dry-run" => dry_run = true,
            _ => return Err(USAGE.into()),
        }
    }
    install::require_root()?;
    let host = Host {
        root: Path::new("/"),
        run: &install::run_command,
    };
    if !dry_run {
        install::ignore_hangups();
    }
    install::uninstall(&host, dry_run, allow_no_root)
}
