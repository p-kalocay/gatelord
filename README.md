# gatelord

SSH authentication for your own servers. It decides who may log in to which server, as which account.

You keep one allow list on one machine (the publisher). The publisher signs it and serves it over HTTPS. Each server downloads it every 30 seconds, checks the signature, and asks its local copy at every login. You still log in with plain `ssh`.

**Status: first version. Unit tested and tested with real logins in throwaway containers (`tests/container/`).** Do not put it on a server you cannot reach another way.

## Quick start

The example has one server, `web1`, and one person, `carl`. It skips the details: read [docs/install.md](docs/install.md) first.

1. Build the program.

```bash
cargo build --release      # makes target/release/gatelord
```

2. On the publisher (as root), install it, make a signing key with an **empty passphrase**, and write the list.

```bash
install -m 755 target/release/gatelord /usr/local/bin/gatelord
mkdir -p /etc/gatelord
ssh-keygen -t ed25519 -N '' -f /etc/gatelord/list_key
```

`/etc/gatelord/list.toml`:

```toml
[people.carl]
keys = ["ssh-ed25519 AAAA..."]   # carl's public key

[web1.root]                      # server "web1", account "root"
allow = ["carl"]
```

```bash
gatelord check /etc/gatelord/list.toml
gatelord publish
```

3. Serve the list over HTTPS and sign it again every hour: [docs/install.md](docs/install.md#publisher).

4. On the server, put an [emergency key](docs/security.md#emergency-key) in root's `authorized_keys` and test it.

5. Copy the program and `list_key.pub` into one folder on the server. There, as root, try first, then install. If the HTTPS certificate comes from your own CA, copy its CA certificate too and add `--ca <file>` to both commands.

```bash
./gatelord install --server web1 --url https://gatelord.example.com --signer list_key.pub --dry-run
./gatelord install --server web1 --url https://gatelord.example.com --signer list_key.pub
```

Keep your session open and [test the logins](docs/install.md#steps) from a second terminal.

## Commands

| Command | Where | What |
|---|---|---|
| `gatelord check <file>` | publisher | find mistakes in the list |
| `gatelord publish [--resign] [--list <file>] [--key <file>] [--out <dir>]` | publisher | sign the list and put it online. `--resign` signs the last published list again |
| `gatelord fetch [--require]` | server | download and verify. A timer runs it |
| `gatelord principals <account>` / `keys <account>` | server | print who may log in. `sshd` runs these |
| `gatelord install` / `uninstall` | server | set up or remove. Both take `--dry-run` |

`gatelord --help` prints all options, `gatelord --version` the version. On a server the installed program is `/usr/local/lib/gatelord/gatelord`, which is not in `PATH`.

## Docs

| Page | What |
|---|---|
| [docs/list-format.md](docs/list-format.md) | how to write the allow list |
| [docs/install.md](docs/install.md) | set up the publisher and the servers, fix problems, remove |
| [docs/security.md](docs/security.md) | what happens on failures, limits, emergency key, way back |

## Develop

```bash
cargo test        # needs ssh-keygen, curl and openssl
cargo clippy --all-targets -- -D warnings
```

## Licence

GPL-3.0-or-later, see `LICENSE`. No warranty: use at your own risk. The authors are not responsible for any harm.
