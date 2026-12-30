# Install

gatelord has two roles. The **publisher** holds the allow list and the signing key and serves the signed list. A **server** is a machine you log in to. It is the same program for both.

Read [security.md](security.md) before you install a server.

## Build

```bash
cargo build --release      # makes target/release/gatelord
```

Built with Rust 1.97; older versions are not tested. The program uses the system's C library, so build on a system that is not newer than your servers. A build on a rolling distro needed glibc 2.39: Debian 13 has it, Debian 12 does not.

## Publisher

Needs: OpenSSH (`ssh-keygen`), a web server (nginx here), a TLS certificate for its name, and systemd. Do all of it as root, with the files from `dist/`.

1. Install the program. The unit in `dist/` expects this path.

```bash
install -m 755 target/release/gatelord /usr/local/bin/gatelord
```

2. Make the folder and the signing key. The passphrase must be empty (`-N ''`), or the hourly re-sign fails. That leaves the file permissions as the key's only protection ([security.md](security.md#limits)): keep it owned by root, mode 600.

```bash
mkdir -p /etc/gatelord
ssh-keygen -t ed25519 -N '' -f /etc/gatelord/list_key
```

3. Write `/etc/gatelord/list.toml` ([list-format.md](list-format.md)) and publish it.

```bash
gatelord check /etc/gatelord/list.toml
gatelord publish
```

The signed list is now in `/var/lib/gatelord/public/current/` (`list` and `list.sig`).

4. Serve it. Copy `dist/nginx.conf` to `/etc/nginx/conf.d/gatelord.conf`. Set your name and certificate paths. Put your servers' networks in the `allow` line and remove the `#` from `allow` and `deny`. Then:

```bash
nginx -t && systemctl reload nginx
```

5. Sign it again every hour. A server refuses a list signed more than 7 days ago.

```bash
cp dist/gatelord-resign.service dist/gatelord-resign.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now gatelord-resign.timer
systemctl start gatelord-resign.service      # must succeed
```

Back up `/etc/gatelord/`, and encrypt the backup. Whoever has `list_key` decides who gets into your servers.

## Server

### Needs

| What | Note |
|---|---|
| OpenSSH server | `sshd_config` must include `sshd_config.d/*.conf` |
| `curl` 8.4 or newer, at `/usr/bin/curl` | a stock Debian 13 LXC template has no `curl`: `apt install curl` |
| `ssh-keygen`, at `/usr/bin/ssh-keygen` | part of the OpenSSH client |
| systemd | |
| Clock | correct. A list signed more than 10 minutes in the future is refused |

### Files to copy to the server

| File | Option | Needed |
|---|---|---|
| the `gatelord` program | | always |
| `list_key.pub` from the publisher | `--signer` | always |
| the CA certificate that signed the publisher's TLS certificate | `--ca` | if it is your own CA. With it, only this CA is trusted for the download |
| the public key of your SSH user CA (one key) | `--user-ca` | if people log in with certificates |

### Steps

1. Put an emergency key in root's `authorized_keys` and test it ([security.md](security.md#emergency-key)).
2. On the publisher, list the server. Give at least one person access to `root`, or install stops.
3. On the server, as root, try it. `--dry-run` downloads the list and checks, and prints what it would write. It changes nothing.

```bash
./gatelord install --server web1 --url https://gatelord.example.com \
  --signer list_key.pub --ca ca.crt --user-ca user_ca.pub --dry-run
```

4. Run it again without `--dry-run`. On success it may print a note, or nothing.
5. Keep that session open. Log in from a second terminal.

```bash
/usr/local/lib/gatelord/gatelord principals root      # names allowed
/usr/local/lib/gatelord/gatelord keys root            # keys allowed
systemctl list-timers gatelord-fetch.timer
```

### What install changes

| What | Path |
|---|---|
| program | `/usr/local/lib/gatelord/gatelord` |
| settings, signer, CA files | `/etc/gatelord/` (`config.toml`, `allowed_signers`, `ca.crt`, `user_ca.pub`) |
| sshd settings | `/etc/ssh/sshd_config.d/00-gatelord.conf` |
| units | `/etc/systemd/system/gatelord-fetch.service`, `.timer` |
| local copy of the list | `/var/lib/gatelord/copy/` |
| system users | `gatelord-fetch` (downloads), `gatelord-lookup` (answers `sshd`) |

It restarts (not reloads) the SSH service.

In `sshd`, gatelord sets:

| Setting | Effect |
|---|---|
| `AuthorizedKeysCommand`, `AuthorizedPrincipalsCommand` (and their users) | `sshd` asks gatelord. Install stops if another command is set here |
| `AuthorizedPrincipalsFile none` | principals files are no longer read |
| `PasswordAuthentication no`, `KbdInteractiveAuthentication no` | password and keyboard-interactive login are off |
| `TrustedUserCAKeys` | only with `--user-ca` |

`authorized_keys` files keep working.

A server that already trusts a user CA keeps it if you leave out `--user-ca`. Certificates from it then need a listed name too.

### When install stops

It leaves or restores the previous state. If it prints `RESTORE INCOMPLETE`, check the listed items before you log out.

| Reason | Way past it |
|---|---|
| the list gives root no access, or `PermitRootLogin`, `PubkeyAuthentication`, `AllowUsers`, `AllowGroups`, `DenyUsers` or `DenyGroups` would keep you out of `root` | fix it, or `--allow-no-root` |
| a `Match` block in `sshd_config` or an included file sets something that decides who gets in, or gatelord cannot follow an `Include` | remove it, or `--allow-match` |
| `--user-ca` would replace other keys in `TrustedUserCAKeys` | `--replace-user-ca` |
| `AuthorizedKeysCommand` or `AuthorizedPrincipalsCommand` is already set (LDAP or SSSD tools, or a systemd `userdbctl` drop-in, do this) | `--replace-ssh-commands`. Logins that depend on that command end; `uninstall` brings it back |
| `curl` is missing or older than 8.4 | install a newer `curl` |
| the list cannot be downloaded or verified, also as the `gatelord-fetch` user | fix the URL, certificate, key or network. An AppArmor profile that keeps `curl` from reading the `--ca` file does this too |
| `sshd -t` already fails, or another setting comes before gatelord's | fix `sshd_config` |

### Change settings or update the program

Run `install` again, from the new program, with **all** the options. Leaving out `--ca` or `--user-ca` removes that file and its setting. A new `--signer` key drops the old copy of the list.

## When something goes wrong

| Symptom | Look at |
|---|---|
| a login is refused | on the server: `/usr/local/lib/gatelord/gatelord principals <account>` (or `keys`). It prints who is allowed, or why the copy is refused |
| `list has expired` | the publisher's `gatelord-resign.timer`, and the server's way to the publisher |
| `list is signed in the future` | the clocks |
| changes do not arrive | did you run `gatelord publish`? Then `journalctl -u gatelord-fetch.service` |
| `server unreachable, keeping the last copy` | the URL, network, certificate |
| `download rejected, keeping the last copy` | bad signature, older number or bad clock. Once, right after a publish, it can be a switch between the two downloads |
| `download rejected, ... cannot get list` or `list.sig` | the web server answers with an error. 404: the URL, or the file is missing on the publisher (run `gatelord publish`). 403: nginx `allow`, or file permissions |
| nginx answers 403 | the `allow` lines, or folder permissions under `/var/lib/gatelord`. `publish` opens the folders it creates to readers, whatever the `umask`; folders that already existed keep their mode (`chmod 755`) |
| `run it as: systemctl start gatelord-fetch.service` | do that; `fetch` must run as `gatelord-fetch` |

## Remove

As root on the server. Read [security.md](security.md#way-back) first.

```bash
/usr/local/lib/gatelord/gatelord uninstall --dry-run
/usr/local/lib/gatelord/gatelord uninstall
```

It refuses when `root` has no key of its own in `authorized_keys` (a line without options), unless you pass `--allow-no-root`. It does not count password login or certificate authorities. A publisher on the same machine keeps its key, list and output.
