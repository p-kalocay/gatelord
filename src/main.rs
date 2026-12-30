mod list;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: gatelord check <file>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["check", file] => check(Path::new(file)),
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
