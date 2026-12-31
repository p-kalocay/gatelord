# The allow list

One TOML file that says who may log in where. You edit it on the publisher (`/etc/gatelord/list.toml`). Whatever is not listed is not allowed by gatelord.

## Example

```toml
[people.carl]
keys = ["ssh-ed25519 AAAA... carl@laptop"]

[people.dana]                     # no keys: certificate only

[web1.root]                       # server "web1", account "root"
allow = ["carl"]

[web1.deploy]
allow = ["carl", "dana"]

[db1.backup]
allow = []                        # nobody
```

## Sections

| Section | Field | Meaning |
|---|---|---|
| `[people.<name>]` | `keys` (optional) | a list of the person's public keys |
| `[<server>.<account>]` | `allow` (required) | names from `people` who may log in to this account on this server |

- `<server>` is the name you give with `gatelord install --server`. It does not have to be the host name.
- `<account>` must already exist on the server. gatelord does not create it.
- No other fields are accepted. There are no groups or wildcards.

## How a person gets in

| Login with | Needs |
|---|---|
| plain key | the key is in that person's `keys`, and the person is in `allow` |
| certificate | the certificate has the person's name as a principal, the person is in `allow`, and the server trusts the CA (`--user-ca`, see [install.md](install.md)) |

A certificate principal equal to the account name (for example `root`) is not enough on its own. The name must be in `allow`.

## Rules

| Rule | Detail |
|---|---|
| Names (person, server, account) | letters, digits, `.`, `_`, `-`; not starting with `.` or `-`; at most 64 characters |
| Names with a dot | quote them: `["web1.lab".deploy]` |
| Reserved server names | `people`, `serial`, `issued`. `check` and `publish` fail on them. A `[people.<account>]` section is read as a person, so the message is `people.<account>: unknown field "allow"` |
| Key types | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` |
| Key lines | `type base64 [comment]`. No `authorized_keys` options. The comment is dropped |
| Size | at most 1 MiB |
| Empty list | refused. At least one `[<server>.<account>]` section is needed. To remove everyone, keep a section with `allow = []` |
| `serial`, `issued` | do not write them; `publish` adds them |

## Check and publish

```bash
# on the publisher
gatelord check /etc/gatelord/list.toml   # prints "/etc/gatelord/list.toml: ok"
gatelord publish                         # prints "gatelord: published list number <n> on this machine (<host name>) ..."
```

Edits do nothing until `publish`. A list with a mistake is not published, and the old one stays online. The hourly re-sign uses the last **published** list, not your file.

Common messages:

| Message | Cause |
|---|---|
| `"<name>" is not in [people]` | `allow` names someone without a `[people.<name>]` section |
| `not a public key line` | wrong type, options in front, or a broken key |
| `OpenSSH cannot read this key` | the line looks right but the key is damaged |
| `unknown field` | a field other than `keys` or `allow` |
| `` <server>.<account>: `allow` is missing `` | a `[<server>.<account>]` section without `allow`; write `allow = []` for nobody |
| `bad name "<name>": use letters, digits, '.', '_', '-' (not first '.' or '-'), at most 64` | a person, server or account name that breaks the name rule |
| `no [<server>.<account>] section in the list` | the file is empty, cut off or holds only `[people]` |
| `` "serial" is reserved: `publish` writes `serial` and `issued` itself `` | `serial` or `issued` in your file, as a field or as a server name |
| `the file starts with a byte order mark, save it as UTF-8 without one` | an editor saved it as "UTF-8 with BOM" |
