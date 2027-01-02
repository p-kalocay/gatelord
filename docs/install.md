# Install

gatelord has two roles. The **publisher** holds the allow list and the signing key and serves the signed list. A **server** is a machine you log in to. It is the same program for both.

Read [security.md](security.md) before you install a server.

## Which machine

The **publisher** holds the list. A **server** is a machine you log in to.

| Command | Run on | Changes |
|---|---|---|
| `gatelord check <file>` | publisher | nothing |
| `gatelord publish` | publisher | the signed list in `/var/lib/gatelord/public/` on the publisher |
| `gatelord install` | each server | that server only: files, two system users, `sshd` settings (restart, password login off), a timer |
| `gatelord uninstall` | each server | that server only: removes what `install` added, restarts `sshd` |
| `gatelord fetch` | server (a timer runs it) | that server's copy of the list |
| `gatelord principals` / `keys <account>` | server (`sshd` runs them) | nothing |

`install` and `uninstall` take `--dry-run`, which changes nothing. No command changes another machine: servers download the list from the publisher themselves.

## Build

```bash
# on your build machine
git clone https://github.com/p-kalocay/gatelord
cd gatelord
cargo build --release      # makes target/release/gatelord
```

Built with Rust 1.97; older versions are not tested. The program uses the system's C library, so build on a system that is not newer than your servers. A build on a rolling distro needed glibc 2.39: Debian 13 has it, Debian 12 does not.

The commands below use paths in the source folder. If you build on another machine, copy the files over:

| To | Copy | Then |
|---|---|---|
| publisher | `target/release/gatelord` and the `dist/` folder, into one folder, keeping these paths | run the publisher commands from that folder |
| server | the [files listed below](#files-to-copy-to-the-server), all into one folder | run the server commands from that folder |

## Publisher

Needs: OpenSSH (`ssh-keygen`), a web server (nginx here), a TLS certificate, and systemd. Do all of it as root, with the files from `dist/`.

gatelord does not make the TLS certificate; get it yourself, from your own CA or a public one. It must be valid for the name or IP address you give servers in `--url`. `dist/nginx.conf` expects it at `/etc/nginx/tls/gatelord.crt`, and its key at `/etc/nginx/tls/gatelord.key`. The folder does not exist on a fresh Debian: `install -d -m 700 /etc/nginx/tls`.

1. Install the program. The unit in `dist/` expects this path.

```bash
# on the publisher
install -m 755 target/release/gatelord /usr/local/bin/gatelord
```

2. Make the folder and the signing key. The passphrase must be empty (`-N ''`), or the hourly re-sign fails. That leaves the file permissions as the key's only protection ([security.md](security.md#limits)): keep it owned by root, mode 600.

```bash
# on the publisher
mkdir -p /etc/gatelord
ssh-keygen -t ed25519 -N '' -f /etc/gatelord/list_key
```

3. Write `/etc/gatelord/list.toml` ([list-format.md](list-format.md)) and publish it. Before you have any server, a list that allows nobody is enough: the two lines `[unused.root]` and `allow = []`.

```bash
# on the publisher
gatelord check /etc/gatelord/list.toml
gatelord publish
```

The signed list is now in `/var/lib/gatelord/public/current/` (`list` and `list.sig`).

4. Serve it. Copy `dist/nginx.conf` to `/etc/nginx/conf.d/gatelord.conf`. Set your name and certificate paths. Put your servers' networks in the `allow` line (one `allow` line for each network) and remove the `#` from `allow` and `deny`. On Debian, nginx's default site also serves plain HTTP on port 80; if you do not use it, remove it: `rm /etc/nginx/sites-enabled/default`. Then:

```bash
# on the publisher
nginx -t && systemctl reload nginx
```

`nginx.conf` must include `conf.d/*.conf` inside `http { }`, or the file is silently ignored. Stock Arch does not: run `mkdir -p /etc/nginx/conf.d`, copy the file, and add `include /etc/nginx/conf.d/*.conf;` inside `http { }`. Then test from a machine that the `allow` line lets in (others get 403, the publisher itself over `127.0.0.1` too):

```bash
# on a server, or another machine the allow line lets in
curl https://gatelord.example.com/list      # with your own CA: add --cacert ca.crt
```

It must print the list, starting with `serial =`.

5. Sign it again every hour. A server refuses a list signed more than 7 days ago.

```bash
# on the publisher
cp dist/gatelord-resign.service dist/gatelord-resign.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now gatelord-resign.timer
systemctl start gatelord-resign.service      # must succeed
```

The unit runs `publish --resign` with the default paths: `--list /etc/gatelord/list.toml`, `--key /etc/gatelord/list_key`, `--out /var/lib/gatelord/public`. If you publish with other paths, add them to `ExecStart`, and change `ReadWritePaths` in the unit and `root` in nginx to match. The unit cannot see `/home` (`ProtectHome=yes`).

Back up `/etc/gatelord/`, and encrypt the backup. Whoever has `list_key` decides who gets into your servers.

### Look after the publisher

**Update the program:** build the new version (`git pull`, then `cargo build --release`), copy it over as under [Build](#build), and run on the publisher, from that folder:

```bash
# on the publisher
install -m 755 target/release/gatelord /usr/local/bin/gatelord
cp dist/gatelord-resign.service dist/gatelord-resign.timer /etc/systemd/system/   # if you did not edit them
systemctl daemon-reload
systemctl start gatelord-resign.service      # must succeed
```

**Renew the TLS certificate before it expires.** Put the new certificate and key at the paths in the nginx file, run `nginx -t && systemctl reload nginx`, and test with `curl` as above. Servers count an expired certificate as "unreachable": nothing fails, and list logins stop when their copy is 7 days old.

If you replace your own CA, first run `install` on every server with a `--ca` file that holds both the old and the new CA certificate.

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
| the public key of your SSH user CA (one key) | `--user-ca` | if entities log in with certificates |

A certificate works when one of its principals is the entity's name in the list. For an entity `dana`, with your CA key `user_ca`:

```bash
# on the machine that holds your user CA key
ssh-keygen -s user_ca -I dana -n dana -V +1d dana.pub      # makes dana-cert.pub, valid for a day
```

### Steps

1. Put an emergency key in root's `authorized_keys` and test it ([security.md](security.md#emergency-key)).
2. On the publisher, add the server to the list (a section such as `[web1.root]`) **and run `gatelord publish`**: servers only see the published list. Give at least one entity access to `root`, or install stops.
3. On the server, as root, try it. `--dry-run` downloads the list and checks, and prints what it would write and who the list allows there. It changes nothing.

```bash
# on the server (web1): changes that machine only
./gatelord install --server web1 --url https://gatelord.example.com \
  --signer list_key.pub --ca ca.crt --user-ca user_ca.pub --dry-run
```

If entities use only plain keys, leave out `--user-ca user_ca.pub`.

A passing dry run does not guarantee that the install passes. The download as the `gatelord-fetch` user, the check that `sshd` really uses gatelord's settings (nothing set before them) and the `sshd` restart happen only for real. If one fails, the previous state is restored.

4. Run it again without `--dry-run`. It first says which machine it sets up. On success it ends like this:

```
Done. This machine (web1) is now server "web1". No other machine was changed.
Changed on this machine:
  wrote /etc/ssh/sshd_config.d/00-gatelord.conf
  ...
  users: created gatelord-fetch and gatelord-lookup
  sshd: restarted; password and keyboard-interactive login are off
  gatelord-fetch.timer: downloads the list every 30 seconds
The list allows on this server:
  root: carl
authorized_keys files still work.
Keep this session open and test a login from another terminal.
To remove, on this machine: /usr/local/lib/gatelord/gatelord uninstall
```
5. Keep that session open until the logins work. From a second terminal, on your own machine:

```bash
# on your own machine
ssh root@web1                        # as an entity the list allows
ssh -F none -o IdentitiesOnly=yes -o IdentityAgent=none -i emergency_key root@web1
ssh-keygen -t ed25519 -N '' -f unlisted_key      # a throwaway key that is nowhere
ssh -F none -o IdentitiesOnly=yes -o IdentityAgent=none -i unlisted_key root@web1
rm unlisted_key unlisted_key.pub
```

The first two must log in; the last must fail with `Permission denied`. `-F none` skips your `ssh` settings, so only the named key is offered; if `web1` is a name from those settings, use the address.

Then on the server:

```bash
# on the server
/usr/local/lib/gatelord/gatelord principals root      # names allowed
/usr/local/lib/gatelord/gatelord keys root            # keys allowed
systemctl list-timers gatelord-fetch.timer
```

The timer runs `fetch`, which succeeds when the publisher is unreachable. `fetch --require` fails instead; `install` uses it to prove that the download works. To check that by hand:

```bash
# on the server
runuser -u gatelord-fetch -- /usr/local/lib/gatelord/gatelord fetch --require
```

### Remove the old keys

`authorized_keys` files keep working after `install`, so removing an entity from the list does not block a key that is still in such a file. To make the list the only way in on a server:

1. Put the entity's key in the list, `publish`, and log in once.
2. Move the old `authorized_keys` files aside (keep the copy), for each account the list covers.
3. From a second terminal, log in again. Keep the first session open until it works.

You can keep a spare key in `authorized_keys` on some servers and not on others ([hosts that keep a spare key](security.md#hosts-that-keep-a-spare-key)). A server **without** one refuses SSH when the list is unusable (for example, no publisher for 7 days): you need its console. `uninstall` then refuses without `--allow-no-root`.

### What install changes

| What | Path |
|---|---|
| program | `/usr/local/lib/gatelord/gatelord` |
| settings, signer, CA files | `/etc/gatelord/` (`config.toml`, `allowed_signers`, `ca.crt`, `user_ca.pub`) |
| sshd settings | `/etc/ssh/sshd_config.d/00-gatelord.conf` |
| units | `/etc/systemd/system/gatelord-fetch.service`, `.timer` |
| local copy of the list | `/var/lib/gatelord/copy/` |
| system users | `gatelord-fetch` (downloads), `gatelord-lookup` (answers `sshd`) |

It restarts (not reloads) the SSH service. Before each start or restart, of SSH and of its own units, it runs `systemctl reset-failed`, so that several runs in a row do not reach systemd's start limit. If `sshd -t` fails while SSH is stopped, it still tries to start it.

In `sshd`, gatelord sets:

| Setting | Effect |
|---|---|
| `AuthorizedKeysCommand`, `AuthorizedPrincipalsCommand` (and their users) | `sshd` asks gatelord. Install stops if another command is set here |
| `AuthorizedPrincipalsFile none` | principals files are no longer read |
| `PasswordAuthentication no`, `KbdInteractiveAuthentication no` | password and keyboard-interactive login are off |
| `TrustedUserCAKeys` | only with `--user-ca` |

`authorized_keys` files keep working.

A server that already trusts a user CA keeps it if you leave out `--user-ca`. Certificates from it then need a listed name too. On a server with no earlier user CA, certificate logins are then refused.

### When install stops

It leaves or restores the previous state. If it prints `RESTORE INCOMPLETE`, check the listed items before you log out.

| Reason | Way past it |
|---|---|
| the list gives root no access (without a user CA, only an entity with a `keys` entry counts), or `PermitRootLogin`, `PubkeyAuthentication`, `AllowUsers`, `AllowGroups`, `DenyUsers` or `DenyGroups` would keep you out of `root` | fix it, or `--allow-no-root` |
| a `Match` block in `sshd_config` or an included file sets something that decides who gets in, or gatelord cannot follow an `Include` | remove it, or `--allow-match` |
| `--user-ca` would replace other keys in `TrustedUserCAKeys` | `--replace-user-ca` |
| `AuthorizedKeysCommand` or `AuthorizedPrincipalsCommand` is already set (LDAP or SSSD tools do this. Stock Arch ships a systemd `userdbctl` drop-in that sets `AuthorizedKeysCommand`, so you need the option there) | `--replace-ssh-commands`. Logins that depend on that command end; `uninstall` brings it back |
| `curl` is missing or older than 8.4 | install a newer `curl` |
| the list cannot be downloaded or verified, also as the `gatelord-fetch` user | fix the URL, certificate, key or network. An AppArmor profile that keeps `curl` from reading the `--ca` file does this too. A URL that redirects shows up as `bad or missing signature`: redirects are not followed |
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
| `publisher unreachable, keeping the last copy` | the URL, the network, the TLS certificate (expired?) |
| `download rejected, keeping the last copy` | bad signature, older number or bad clock. A URL that redirects also shows up like this. Once, right after a publish, it can be a switch between the two downloads |
| `download rejected, ... cannot get list` or `list.sig` | the web server answers with an error. 404: the URL, or the file is missing on the publisher (run `gatelord publish`). 403: nginx `allow`, or file permissions |
| nginx answers 403 | the `allow` lines, or folder permissions under `/var/lib/gatelord`. `publish` opens the folders it creates to readers, whatever the `umask`; folders that already existed keep their mode (`chmod 755`) |
| `run it as: systemctl start gatelord-fetch.service` | do that; `fetch` must run as `gatelord-fetch` |

## Remove

As root on the server. Read [security.md](security.md#way-back) first.

```bash
# on the server: changes that machine only
/usr/local/lib/gatelord/gatelord uninstall --dry-run
/usr/local/lib/gatelord/gatelord uninstall
```

It refuses when `root` has no key of its own in `authorized_keys` (a line without options). It also refuses, even with such a key, when `sshd` settings keep root out (`PermitRootLogin no` or `forced-commands-only`, `PubkeyAuthentication no`, `AllowUsers`, `AllowGroups`, `DenyUsers`, `DenyGroups`). `--allow-no-root` overrides both. It does not count password login or certificate authorities. A publisher on the same machine keeps its key, list and output.

### Remove the publisher

Uninstall the servers first: without a publisher, list logins stop when their copy is 7 days old. Then, as root on the publisher:

```bash
# on the publisher
systemctl disable --now gatelord-resign.timer
rm /etc/systemd/system/gatelord-resign.service /etc/systemd/system/gatelord-resign.timer
systemctl daemon-reload
rm /etc/nginx/conf.d/gatelord.conf
nginx -t && systemctl reload nginx
rm /usr/local/bin/gatelord
```

`/etc/gatelord/` (with the signing key) and `/var/lib/gatelord/public/` are your data and stay. Delete them yourself if you no longer want them.
