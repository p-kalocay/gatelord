# gatelord

SSH authentication for your own servers: decides who may log in to which server, as which account. Access is changed in one place; each server keeps a verified copy of the allow list.

**Status: early. First version, not yet tested with real logins.**

## Commands

| Command | Where | What |
|---|---|---|
| `gatelord check <file>` | publisher | find mistakes in the list |
| `gatelord publish` | publisher | sign the list and put it online; `--resign` signs the last published one again |
| `gatelord fetch` | server | download and verify (run by a timer) |
| `gatelord principals\|keys <account>` | server | what `sshd` asks at login |
| `gatelord install` / `uninstall` | server | set up or remove, with `--dry-run` |

## List

```toml
[people.carl]
keys = ["ssh-ed25519 AAAA..."]   # plain keys; a certificate matches by the name "carl"

[web1.deploy]                    # server "web1", account "deploy"
allow = ["carl"]
```

## Publisher

Put the list in `/etc/gatelord/list.toml`, make the signing key (`ssh-keygen -t ed25519 -f /etc/gatelord/list_key`) and run `gatelord publish` as root. Serve `/var/lib/gatelord/public/current` over HTTPS and sign it again every hour: see `dist/`, which expects the program at `/usr/local/bin/gatelord`. A server refuses a list that is older than 7 days.

## Server

Needs OpenSSH, `curl` 8.4 or newer and systemd.

```bash
gatelord install --server web1 --url https://gatelord.example.com --signer list_key.pub --ca ca.crt --user-ca user_ca.pub --dry-run
```

Run it again without `--dry-run`. Keys in `authorized_keys` keep working, also for people you removed from the list. Password login is turned off.

If an AppArmor profile keeps `curl` from reading `/etc/gatelord` (seen on Arch Linux), `--ca` does not work there; install then stops and restores the previous state.

## Build

```bash
cargo build --release
cargo test        # needs ssh-keygen, curl and openssl
cargo clippy --all-targets -- -D warnings
```

## Licence

GPL-3.0-or-later, see `LICENSE`. No warranty: use at your own risk. The authors are not responsible for any harm.
