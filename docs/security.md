# Security

What gatelord protects, what happens when something breaks, and how to get back in.

**Status: unit tested and tested with real logins in throwaway containers** (`tests/container/`). In use for a short time only.

## Trust

| Part | What it can do |
|---|---|
| root on the publisher, or whoever has `list_key` | give anyone access to any server |
| the web server or the network | block updates, or serve an older signed list that the server has not passed yet (under 7 days old). It cannot forge one |
| `gatelord-fetch` user on a server | replace the local copy with any correctly signed list, also an older one under 7 days old |
| `gatelord-lookup` user | read the copy and answer `sshd` |

A server accepts a list only if the signature is right, its number is not lower than the copy's, and it was signed in the last 7 days. Downloads use HTTPS, follow no redirects and use no proxy. Every login checks the signature and age of the local copy again.

## Failures

"Refused" means access from the list is refused. Keys in `authorized_keys` still work.

| Case | Result |
|---|---|
| no complete download: publisher or network down, TLS certificate error (expired, wrong name, unknown CA), timeout, cut-off download | counts as unreachable: `gatelord-fetch.service` **succeeds**, the last copy is used for up to 7 days after it was signed. Then refused |
| the web server answers with an HTTP error (missing, forbidden), or a file is too large | rejected, the last copy stays, `gatelord-fetch.service` fails |
| the list arrives but is unsigned, older, expired or signed in the future, or the URL redirects | rejected, the last copy stays, `gatelord-fetch.service` fails |
| local copy missing, unreadable or changed | refused |
| list with a mistake | `publish` refuses, the old list stays online |
| publisher signing fails for 7 days | refused on every server |
| server clock far off | refused |

## Limits

- **The signing key has no passphrase**, because the hourly re-sign runs unattended. Only file permissions protect it: whoever can read the file, a backup or a disk image with it can sign lists. `ssh-keygen` makes it readable by its owner alone and refuses to sign when the owner runs it on a key that group or others can read; gatelord checks nothing more.
- **Keys in `authorized_keys` keep working**, also for an entity you removed from the list. Check those files on each server.
- **Removal does not close an open session.** It applies to new logins.
- Removal reaches a server at its next download, about every 30 seconds, only if the server can reach the publisher. The container test expects under 60 seconds.
- **Nothing alerts you.** An unreachable publisher is not a failure of `gatelord-fetch.service`: it logs `publisher unreachable` and succeeds. A rejected download makes the service fail. Watch both in the journal, and watch `gatelord-resign.service` on the publisher.
- **Renew the publisher's TLS certificate in time** ([install.md](install.md#look-after-the-publisher)). Once it has expired, no server gets updates and no service fails.
- Every server gets the whole list: all names, public keys and rules. Any local user on a server can read the copy. Anyone who can reach the web server can download it; limit that with nginx `allow`.
- `Match` blocks are checked only by `install`. One added later is not seen and can get past the list.
- `cert-authority` lines in `authorized_keys` are not controlled by the list.
- SELinux has not been tried.

## Emergency key

A plain SSH key in root's `authorized_keys`. It does not depend on gatelord, the publisher or the list. Put one on every server before you install. Which servers keep it afterwards is your choice (see below).

1. Make a key that you keep offline and use for nothing else.
2. Add its public key to `/root/.ssh/authorized_keys`, as a line **without options** (`uninstall` only counts such lines).
3. Log in with it before you install gatelord, and again after.

Do not put it in the allow list. It is not removed by anything gatelord does.

## Hosts that keep a spare key

You do not have to choose one way for all servers. A common split: the servers you need to repair things keep a key in `authorized_keys` as a backup way in; the rest rely on the list only.

| Host (example) | Keeps a key in `authorized_keys` | If the list is unusable |
|---|---|---|
| the publisher | yes | SSH still works, so you can fix the publisher |
| the CA, git or hypervisor hosts | yes | SSH still works |
| `web1`, `web2` | no | SSH refused; use the machine's console |

Keep your own record of which server is which. Whatever key stays in `authorized_keys` keeps working after you remove it from the list. For a host without one, make sure you can reach its console, and how to remove the old files is in [install.md](install.md#remove-the-old-keys).

## Way back

| Situation | Do |
|---|---|
| you can log in as root | `/usr/local/lib/gatelord/gatelord uninstall` ([install.md](install.md#remove)) |
| gatelord refuses you | log in with the emergency key, then `uninstall` or fix the cause |
| no SSH login works | use the machine's console: delete `/etc/ssh/sshd_config.d/00-gatelord.conf`, then `systemctl reset-failed ssh` and `systemctl restart ssh` (or `sshd`) |

`uninstall` ends all access that exists only through the list. Password login and your other `sshd` settings apply again.

## If the signing key is lost or stolen

1. On the publisher, make a new key and run `gatelord publish`.
2. Run `gatelord install` again on every server with the new `--signer` ([install.md](install.md#change-settings-or-update-the-program)).

**Finish step 2 within 7 days.** A server not yet updated rejects lists signed with the new key and keeps its old copy. That copy expires 7 days after the old key last signed it, and list logins stop there. With the hourly re-sign, that can be up to an hour less than 7 days after step 1.

Until step 2 is done, a server still accepts lists signed with the old key.
