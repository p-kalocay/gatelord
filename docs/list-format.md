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
| Reserved server names | `people`, `serial`, `issued`. `check` does not catch `serial` and `issued`; `publish` fails on them with a TOML parse error |
| Key types | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` |
| Key lines | `type base64 [comment]`. No `authorized_keys` options. The comment is dropped |
| Size | at most 1 MiB |
| Empty list | refused. At least one `[<server>.<account>]` section is needed. To remove everyone, keep a section with `allow = []` |
| `serial`, `issued` | do not write them; `publish` adds them |

## Check and publish

```bash
gatelord check /etc/gatelord/list.toml   # prints "/etc/gatelord/list.toml: ok"
gatelord publish                         # prints "gatelord: published list number <n>"
```

Edits do nothing until `publish`. A list with a mistake is not published, and the old one stays online. The hourly re-sign uses the last **published** list, not your file.

Common messages:

| Message | Cause |
|---|---|
| `"<name>" is not in [people]` | `allow` names someone without a `[people.<name>]` section |
| `not a public key line` | wrong type, options in front, or a broken key |
| `OpenSSH cannot read this key` | the line looks right but the key is damaged |
| `unknown field` | a field other than `keys` or `allow` |
