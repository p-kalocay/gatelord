//! `gatelord fetch`: download, verify, keep or reject.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use toml::{Table, Value};

use crate::list::{self, MAX_LIST_BYTES};
use crate::signed::{self, MAX_SIG_BYTES};

const CURL: &str = "/usr/bin/curl";
/// curl's exit code, with `--fail`, when the server answers with an HTTP error.
const CURL_HTTP_ERROR: i32 = 22;
/// curl's exit code for `--max-filesize`.
const CURL_TOO_LARGE: i32 = 63;

/// `config.toml` of a server.
pub struct Config {
    /// The name this server has in the list.
    pub server: String,
    /// Where `list` and `list.sig` are.
    pub url: String,
    /// The only CA trusted for the download; without it the system's CAs.
    pub ca: Option<PathBuf>,
}

impl Config {
    pub fn read(path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut table: Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let mut take = |field: &str| match table.remove(field) {
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(format!("`{field}` must be a string")),
            None => Ok(None),
        };
        let server = take("server")?.ok_or("`server` is missing")?;
        let url = take("url")?.ok_or("`url` is missing")?;
        let ca = take("ca")?.map(PathBuf::from);
        list::no_more_fields(&table, "config")?;
        let config = Config { server, url, ca };
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<(), String> {
        list::check_name(&self.server)?;
        let printable = self
            .url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"'\\".contains(&b));
        if !self.url.starts_with("https://") || !printable {
            return Err(format!(
                "url must be a plain https:// address: {:?}",
                self.url
            ));
        }
        Ok(())
    }

    /// Literal strings: `check` refuses the characters that would end one.
    pub fn to_toml(&self) -> Result<String, String> {
        let mut text = format!("server = '{}'\nurl = '{}'\n", self.server, self.url);
        if let Some(ca) = &self.ca {
            let ca = ca.to_str().ok_or("CA path is not UTF-8")?;
            if ca.contains('\'') || ca.chars().any(char::is_control) {
                return Err(format!("CA path has a quote or control character: {ca:?}"));
            }
            text.push_str(&format!("ca = '{ca}'\n"));
        }
        Ok(text)
    }
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Updated(u64),
    Unchanged,
    /// Why; the last copy stays in use.
    Unreachable(String),
}

impl Outcome {
    /// For a caller that needs proof that the download works.
    pub fn require(self) -> Result<Outcome, String> {
        match self {
            Outcome::Unreachable(why) => Err(format!(
                "cannot download the list from the publisher: {why}"
            )),
            done => Ok(done),
        }
    }
}

/// Replaces the copy in `state` only with a signed, well formed, current list that is not older.
pub fn fetch(config: &Config, signers: &Path, state: &Path) -> Result<Outcome, String> {
    let _lock = signed::lock(state)?;
    let new = signed::new_version_dir(state)?;
    let outcome = fetch_into(config, signers, state, &new);
    if !matches!(outcome, Ok(Outcome::Updated(_))) {
        fs::remove_dir_all(&new).map_err(|e| format!("{}: {e}", new.display()))?;
    }
    outcome
}

fn fetch_into(
    config: &Config,
    signers: &Path,
    state: &Path,
    new: &Path,
) -> Result<Outcome, String> {
    for (name, max) in [("list", MAX_LIST_BYTES), ("list.sig", MAX_SIG_BYTES)] {
        if let Some(why) = download(config, name, &new.join(name), max)? {
            return Ok(Outcome::Unreachable(why));
        }
    }
    accept(signers, state, new)
}

fn accept(signers: &Path, state: &Path, new: &Path) -> Result<Outcome, String> {
    let (bytes, list) = signed::read_verified(new, signers)?;
    signed::check_age(list.issued, signed::now())?;

    // Not verified again: only this user writes the copy, and after a change of the signing key
    // the old serial must still count. An unreadable copy is simply replaced.
    let old = signed::read_limited(&state.join("current/list"), MAX_LIST_BYTES).unwrap_or_default();
    let old_serial = std::str::from_utf8(&old)
        .ok()
        .and_then(|text| list::parse_signed(text).ok())
        .map(|old| old.serial);
    if old_serial.is_some_and(|old| list.serial < old) {
        return Err(format!(
            "list number {} is older than the copy",
            list.serial
        ));
    }
    if old == bytes && signed::read_verified(&state.join("current"), signers).is_ok() {
        return Ok(Outcome::Unchanged);
    }
    signed::switch_to(state, new)?;
    Ok(Outcome::Updated(list.serial))
}

/// `Ok(Some(why))` when the server could not be reached. A server that answers with an error
/// is not unreachable: something is wrong there that someone has to fix.
fn download(config: &Config, name: &str, to: &Path, max: usize) -> Result<Option<String>, String> {
    let mut curl = Command::new(CURL);
    // -q first: no curlrc. No -L: redirects are not followed.
    curl.args(["-q", "--silent", "--show-error", "--fail", "--globoff"])
        .args(["--proto", "=https", "--noproxy", "*"])
        .args(["--connect-timeout", "5", "--max-time", "10"])
        .args(["--max-filesize", &max.to_string()]);
    if let Some(ca) = &config.ca {
        curl.arg("--cacert").arg(ca).args(["--capath", "/dev/null"]);
    }
    // curl writes to a pipe and we write the file: an AppArmor profile for curl (Arch has
    // one) does not let it write here.
    let output = curl
        .arg(format!("{}/{name}", config.url.trim_end_matches('/')))
        .output()
        .map_err(|e| format!("{CURL}: {e}"))?;
    let too_large = || Err(format!("{name} is larger than {max} bytes"));
    if output.status.code() == Some(CURL_TOO_LARGE) || output.stdout.len() > max {
        too_large()
    } else if output.status.success() {
        fs::write(to, output.stdout).map_err(|e| format!("{}: {e}", to.display()))?;
        Ok(None)
    } else {
        let why = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if output.status.code() == Some(CURL_HTTP_ERROR) {
            Err(format!("cannot get {name}: {why}"))
        } else {
            Ok(Some(why))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::testing::{TempDir, keypair, put_signed, signers};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Stdio};
    use std::time::Duration;

    fn text(serial: u64, issued: u64) -> String {
        format!("serial = {serial}\nissued = {issued}\n[web1.deploy]\nallow = []\n")
    }

    #[test]
    fn keeps_or_rejects() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        keypair(&dir, "other");
        let signers = signers(&dir, &public);
        let (state, incoming) = (dir.path("state"), dir.path("incoming"));
        let now = signed::now();
        let offer = |key: &str, text: &str| {
            put_signed(&incoming, &dir.path(key), text);
            let _lock = signed::lock(&state).unwrap();
            let new = signed::new_version_dir(&state).unwrap();
            for name in ["list", "list.sig"] {
                fs::copy(incoming.join("current").join(name), new.join(name)).unwrap();
            }
            accept(&signers, &state, &new)
        };
        let copy = || fs::read_to_string(state.join("current/list")).unwrap();

        assert_eq!(offer("key", &text(5, now)), Ok(Outcome::Updated(5)));
        assert_eq!(offer("key", &text(5, now)), Ok(Outcome::Unchanged));
        assert!(offer("key", &text(4, now)).is_err(), "older number");
        assert!(offer("other", &text(9, now)).is_err(), "wrong key");
        assert!(offer("key", &text(9, now - 8 * 86400)).is_err(), "expired");
        assert!(offer("key", &text(9, now + 3600)).is_err(), "future");
        assert!(offer("key", "serial = 9\nissued = 1\nbroken [").is_err());
        assert_eq!(copy(), text(5, now));

        // A damaged copy is repaired by the same list, but still refuses an older one.
        fs::write(state.join("current/list.sig"), "junk").unwrap();
        assert!(offer("key", &text(4, now)).is_err());
        assert_eq!(offer("key", &text(5, now)), Ok(Outcome::Updated(5)));
        assert_eq!(offer("key", &text(6, now)), Ok(Outcome::Updated(6)));
    }

    #[test]
    fn unreachable_is_an_error_when_required() {
        assert!(Outcome::Unreachable("x".into()).require().is_err());
        assert_eq!(Outcome::Unchanged.require(), Ok(Outcome::Unchanged));
    }

    #[test]
    fn config() {
        let good = "server = \"web1\"\nurl = \"https://lists.example\"\n";
        let config = Config::parse(good).unwrap();
        assert_eq!(
            Config::parse(&config.to_toml().unwrap()).unwrap().url,
            config.url
        );
        for bad in [
            "server = \"web1\"\n",
            "server = \"web1\"\nurl = \"http://lists.example\"\n",
            "server = \"web 1\"\nurl = \"https://lists.example\"\n",
            "server = \"web1\"\nurl = \"https://lists.example\"\nextra = 1\n",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// A throwaway CA and HTTPS server (`openssl s_server`) serving the files in `dir/www`.
    struct Https(Child, u16);

    impl Drop for Https {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn openssl(dir: &TempDir, args: &str) {
        let status = Command::new("openssl")
            .args(args.split(' '))
            .current_dir(&dir.0)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "openssl {args}");
    }

    /// `mode`: `-WWW` serves the files, `-HTTP` sends them as whole responses, status line first.
    fn serve(dir: &TempDir, mode: &str) -> Https {
        let ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1";
        openssl(
            dir,
            &format!("req -x509 {ec} -keyout ca.key -out ca.crt -subj /CN=testca"),
        );
        openssl(
            dir,
            &format!("req -x509 {ec} -keyout ca2.key -out ca2.crt -subj /CN=otherca"),
        );
        openssl(
            dir,
            &format!(
                "req -x509 {ec} -keyout tls.key -out tls.crt -subj /CN=server -CA ca.crt -CAkey ca.key \
                 -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=CA:FALSE"
            ),
        );
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new("openssl")
            .args([
                "s_server",
                "-quiet",
                mode,
                "-cert",
                "../tls.crt",
                "-key",
                "../tls.key",
            ])
            .args(["-accept", &format!("127.0.0.1:{port}")])
            .current_dir(dir.path("www"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Https(child, port);
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return server;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("test server did not start");
    }

    #[test]
    fn a_file_the_server_does_not_have_is_an_error() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        let signers = signers(&dir, &public);
        let state = dir.path("state");
        fs::create_dir(dir.path("www")).unwrap();
        let ok = "HTTP/1.0 200 OK\r\n\r\n";
        let list = format!("{ok}{}", text(5, signed::now()));
        fs::write(dir.path("www/list"), list).unwrap();
        let gone = "HTTP/1.0 404 Not Found\r\n\r\n";
        fs::write(dir.path("www/list.sig"), gone).unwrap();
        let server = serve(&dir, "-HTTP");
        let config = Config {
            server: "web1".into(),
            url: format!("https://127.0.0.1:{}", server.1),
            ca: Some(dir.path("ca.crt")),
        };
        let error = fetch(&config, &signers, &state).unwrap_err();
        assert!(
            error.contains("list.sig") && error.contains("404"),
            "{error}"
        );
    }

    #[test]
    fn downloads_over_https_with_the_given_ca_only() {
        let dir = TempDir::new();
        let public = keypair(&dir, "key");
        let signers = signers(&dir, &public);
        let state = dir.path("state");
        fs::create_dir(dir.path("www")).unwrap();
        let publish = |text: &str| {
            fs::write(dir.path("www/list"), text).unwrap();
            signed::sign(&dir.path("key"), &dir.path("www/list")).unwrap();
        };
        let now = signed::now();
        publish(&text(5, now));
        let server = serve(&dir, "-WWW");
        let mut config = Config {
            server: "web1".into(),
            url: format!("https://127.0.0.1:{}", server.1),
            ca: Some(dir.path("ca.crt")),
        };

        assert_eq!(fetch(&config, &signers, &state), Ok(Outcome::Updated(5)));
        let unreachable = |outcome| matches!(outcome, Ok(Outcome::Unreachable(_)));

        config.ca = Some(dir.path("ca2.crt"));
        assert!(unreachable(fetch(&config, &signers, &state)), "other CA");
        config.ca = None;
        assert!(
            unreachable(fetch(&config, &signers, &state)),
            "unknown to the system"
        );
        config.ca = Some(dir.path("ca.crt"));

        fs::remove_file(dir.path("www/list.sig")).unwrap();
        publish(&format!(
            "{}#{}\n",
            text(9, now),
            "x".repeat(MAX_LIST_BYTES)
        ));
        let too_large = fetch(&config, &signers, &state);
        assert!(too_large.unwrap_err().contains("larger than"));

        drop(server);
        assert!(unreachable(fetch(&config, &signers, &state)), "server off");
        assert_eq!(
            fs::read_to_string(state.join("current/list")).unwrap(),
            text(5, now)
        );
        let leftovers = fs::read_dir(&state).unwrap().count();
        assert_eq!(leftovers, 3, "lock, current and one version");
    }
}
