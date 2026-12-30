mod fetch;
mod list;
mod publish;
mod signed;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  gatelord check <file>
  gatelord publish [--resign] [--list <file>] [--key <file>] [--out <dir>]
  gatelord fetch";

const PUBLISH_LIST: &str = "/etc/gatelord/list.toml";
const PUBLISH_KEY: &str = "/etc/gatelord/list_key";
const PUBLISH_OUT: &str = "/var/lib/gatelord/public";
const CONFIG: &str = "/etc/gatelord/config.toml";
const SIGNERS: &str = "/etc/gatelord/allowed_signers";
const COPY: &str = "/var/lib/gatelord/copy";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.split_first() {
        Some((&"check", [file])) => check(Path::new(file)),
        Some((&"publish", options)) => publish(options),
        Some((&"fetch", [])) => fetch(),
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
    list::parse(&text).map_err(|e| format!("{}: {e}", file.display()))?;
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

fn fetch() -> Result<(), String> {
    let config = fetch::Config::read(Path::new(CONFIG))?;
    match fetch::fetch(&config, Path::new(SIGNERS), Path::new(COPY))
        .map_err(|e| format!("download rejected, keeping the last copy: {e}"))?
    {
        fetch::Outcome::Updated(serial) => println!("gatelord: list updated to number {serial}"),
        fetch::Outcome::Unchanged => {}
        fetch::Outcome::Unreachable(why) => {
            println!("gatelord: server unreachable, keeping the last copy: {why}");
        }
    }
    Ok(())
}
