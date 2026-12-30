# gatelord

SSH authentication for your own servers: decides who may log in to which server, as which account. Access is changed in one place; each server keeps a verified copy of the allow list.

**Status: early. First version, not yet tested with real logins.**

## Commands

| Command | Where | What |
|---|---|---|
| `gatelord check <file>` | publisher | find mistakes in the list, including keys OpenSSH cannot read |
| `gatelord publish` | publisher | sign the list and put it online; `--resign` signs the last published one again |
| `gatelord fetch` | server | download and verify (run by a timer); with `--require`, an unreachable server is an error |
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

Put the list in `/etc/gatelord/list.toml`, make the signing key (`ssh-keygen -t ed25519 -f /etc/gatelord/list_key`) and run `gatelord publish` as root. Serve `/var/lib/gatelord/public/current` over HTTPS and sign it again every hour: see `dist/`, which expects the program at `/usr/local/bin/gatelord`. A server refuses a list that is older than 7 days. `dist/nginx.conf` shows how to let only your servers download it.

## Server

Needs OpenSSH, `curl` 8.4 or newer and systemd.

```bash
gatelord install --server web1 --url https://gatelord.example.com --signer list_key.pub --ca ca.crt --user-ca user_ca.pub --dry-run
```

Run it again without `--dry-run`. Keys in `authorized_keys` keep working, also for people you removed from the list. Password login is turned off, and an `AuthorizedPrincipalsFile` is no longer read.

Install stops, leaving or restoring the previous state, when:

| Case | Way past it |
|---|---|
| the list, `PermitRootLogin`, `PubkeyAuthentication`, `AllowUsers`, `AllowGroups`, `DenyUsers` or `DenyGroups` would keep you out of `root` | `--allow-no-root` |
| a `Match` block in `sshd_config` or an included file sets something that decides who gets in | `--allow-match` |
| `--user-ca` would replace other keys in `TrustedUserCAKeys` | `--replace-user-ca` |
| `curl` is older than 8.4, or the `gatelord-fetch` user cannot download the list | none |

The download is tried once as the `gatelord-fetch` user, so an AppArmor profile that keeps `curl` from reading `/etc/gatelord` (seen on Arch Linux, with `--ca`) makes install stop. Installing with another `--signer` key drops the old copy of the list.

`gatelord uninstall` refuses when `root` has no plain key of its own in `authorized_keys`, unless you pass `--allow-no-root`. It does not count password login or other certificate authorities.

## Limits

- Nothing alerts you when `gatelord-fetch.service` or `gatelord-resign.service` keeps failing. A server that cannot fetch keeps its copy and refuses logins from the list once that is 7 days old. Watch the units with your own monitoring.
- The rule that a list number never goes down is kept by the `gatelord-fetch` user. Someone who takes over that user can put an older signed list back, as long as it is less than 7 days old.
- A `Match` block only counts at install time; one added later is not seen.

## Build

```bash
cargo build --release
cargo test        # needs ssh-keygen, curl and openssl
cargo clippy --all-targets -- -D warnings
```

## Licence

GPL-3.0-or-later, see `LICENSE`. No warranty: use at your own risk. The authors are not responsible for any harm.
