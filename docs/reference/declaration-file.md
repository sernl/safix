# Declaration file

## What this page is for

This page describes `safix.toml`, the declarations both resolvers read for users, machines and their secrets.
It lists every table and field, what each refuses, and where it differs from secretspec's `secretspec.toml`, whose declaration vocabulary it accepts.
A project that uses one on a machine without nix is indexed in [examples](../../examples/README.md).

## Where safix finds it

A run reads its declarations from the first of these that applies.

1. `--entry <file>` or `SAFIX_ENTRY`: a file ending in `.toml` is a declaration file; any other file is a nix entry.
2. A `safix.toml` in the working directory or a parent of it, up to the repository root. It must sit at the root; one found below it is refused with `safix::declaration_not_at_root`.
3. The repository's flake.

A declaration file is resolved by the resolver built into `safix`, and no `nix` is run.
A file whose `[project] resolver` is `"nix"` is left to the flake instead, which reads it through `flake.safix.declarationFile`; see [Declarations](declarations.md#flakesafixdeclarationfile).
Both resolvers compute the same placements, audiences and recipient policy from one file, and a flake check holds them to that over a set of fixtures.

## The tables

#### `[project]`

*Required.* `name` (string) and `revision`, which must be `"1.0"`.
`extends` (array of strings) names further declaration files or directories holding one, relative to this file.
`resolver` is `"rust"`, the default, or `"nix"`.
`require_reason` is `true`, `false` or `"agents"`; see [Differences from secretspec](#differences-from-secretspec).

#### `[signing]`

`required = true` turns on [file signing](../guides/signing.md).
Give each signer a public SSH key in `users.<name>.signing_key` or `signing.signers.<name>.key`.
The optional lists `users.<name>.signing_directories` and `signing.signers.<name>.directories` limit a signer to logical directories.
Only unrestricted signers can approve a roster.

#### `[users.<name>]`

One person.
`recipient` (string) is the key their files are encrypted to; `recipient_note` (string) is a comment written beside it in the recipient policy.
Every note may span lines, and one holding a carriage return, another Unicode line break or a control character is refused, because sops would read what follows it as policy.
`[users.<name>.recovery_recipients.<anchor>]` adds a recovery identity, with `key` (string, required) and `note` (string).
A user name and an anchor match `[a-z0-9][a-z0-9_-]*`.

#### Subjects and grants

A holder can grant an entry to a person, a machine, a service, a group, an organization or the current owner of a machine.
Give each subject a different name.
Use the name itself in `shared_with`, or `ownerOf.web` for the owner of `web`.
A service grant installs the entry on each machine of the service, under the service name.
For example, the template below reads `api/token`, not `token`.

```toml
[project]
name = "web"
revision = "1.0"

[users.alice]
recipient = "age1…"
escrowed_to = ["office"]
managed_by = "office"
per_host.web.omit.token = {}
per_tag.production.force.token = { mode = "0600" }

[users.bob]
recipient = "age1…"

[organizations.office]
managers = ["bob"]
custody.recovery = { key = "age1…", note = "Office safe" }

[machines.web]
owner = "alice"
recipient = "age1…"
recipient_note = "Production server"
deploy_to = "admin@web"
tags = ["production"]
identity.key_file = "/var/lib/safix/key"
installer.keep_generations = 2

[services.api]
machines = ["web"]
owner = "office"
user = "backend"
group = "backend"

[groups.operators]
members = ["bob", "api"]

[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["operators"] }
CERT = { held_by = "alice", shared_with = ["web"] }

[machines.web.templates.env]
content = "TOKEN=<safix:api/token>"
owner = "backend"
restart_units = ["api.service"]

[machines.web.converted_secrets.leaf]
from = "cert"
type = "x509_certificate"
```

Replace each `age1…` with a different public recipient.
`deploy_to` sets the optional SSH address for [deploy](cli/hosts.md#deploy), as a host or `user@host`.
A machine that has no key yet can declare `pending = true` instead of a recipient.
A machine or service's `owner` names a user or an organization, not a Unix account.
A service's `user` and `group` name the Unix accounts that own its installed entries.

`[groups.<name>]` lists people, machines, services or other groups in `members`, without cycles.
`[silos.<name>]` lists groups that must stay separate, as in `groups = ["payroll", "audit"]`.
One group belongs to at most one silo set.
An audience must not reach both groups, even through nested membership, and a recovery key must not cross that boundary.

An organization's `managers` are people.
A user's `managed_by` delegates administration, not decryption.
`escrowed_to` consents to the named organizations' custody keys opening the user's files.
Each `[organizations.<name>.custody.<anchor>]` holds a public `key` and an optional `note`.

The user's `per_host.<hostname>` and `per_tag.<tag>` select entries for that person, not for the system.
Each has `add`, `omit` and `force` tables keyed by entry name, applied in that order across matching scopes.
Within each step a host override applies first and tags follow in the machine’s declared order.
The last matching override replaces the whole earlier override for that entry.
An override can set `path`, `mode` or `rotation`.
Here `force` restores the entry the host omitted.
These selections do not grant a recipient access.

#### Machine settings

`[machines.<name>.identity]` takes `key_file`, `ssh_key_paths` (an array), `gnupg_home` and `ssh_key_command` (an argument vector starting with an absolute program path).
Identity paths must be absolute and outside the Nix store.
Declare paths, never key material.

`[machines.<name>.installer]` takes `keep_generations` (one by default, zero keeps all), `use_tmpfs` (default false) and `log` (an array of `key_import` and `secret_changes`, empty by default).
`accept_unencrypted_identity` and `accept_hibernation` acknowledge exposure of the early boot identity or installed values on this machine alone, and default to false.
Do not set them on a machine whose installer lacks the corresponding check.
`initrd_identity` names an existing subject with a separate age recipient dedicated to this machine's early entries.
The name grants no access: include the subject in each such entry's audience.
See [early boot](../guides/servers-without-nix.md#early-boot) for enrolment and recovery.

A template's `content` is public text with `<safix:entry>` placeholders for the installer to fill in memory.
A conversion takes `from`, a resolved entry name, and a conversion `type` and `format` as in [Certificates and keys](#certificates-and-keys).
Both take `path`, `mode`, `owner`, `group`, `uid`, `gid`, `delivery`, `restart_units` and `reload_units`.
A conversion can set `needed_for` and must give its own `accept_unencrypted_boot` for the boot loader.

With Nix, setting `safix.machine = "web"` selects these settings as defaults for that machine.
The host's own options win, including a template or conversion with the same name.
Without Nix there is no second set of options to merge.

#### Hooks and extra files

Write these at the top of the file, before any table.
`onboarding_hook` and `enroll_hook` are shell fragments run at the repository root after the respective commit.
The first receives a name, a recipient and any host names; the second receives a name, a card serial and a recipient.
`extra_governed_files` lists repository-relative files that an existing audience rule covers but that no entry requires, such as another YAML file beside a keyed YAML document.
It creates no recipient rule.

#### `[vault]`

`naming_key` is at least 64 lowercase hexadecimal characters, visible to anyone who can read the declaration.
It determines opaque file names, not who can decrypt the files.
With the Rust resolver, set `root` to the relative path of a second Git checkout under this repository, for example `root = "vault"`.
A submodule records the vault version; a plain clone does not.
Safix never fetches either or follows a symbolic link in the path.
For a Nix build, `root` names a directory relative to the flake source; omit it if a separate locked input supplies `flake.safix.vault.root`.
See [Vault](../guides/vault.md).


#### `[age_plugins.<name>]`

One age plugin a recipient here may name, by the name its recipients carry (`age1<name>1…`); the same record as [`flake.safix.agePlugins.<name>`](declarations.md#flakesafixageplugins).
`interactive` (boolean, default `true`) says whether decrypting with its keys needs a person present; an interactive plugin's recipient is never anyone's primary recipient.
`generate` (array of strings) is the argument vector `safix enroll --plugin <name>` runs `age-plugin-<name>` with to print a new identity.
A plugin name is lower-case letters, digits, `+`, `.`, `_` and `-`; `yubikey`, the built-in card plugin, and `pq`, `tag` and `tagpq`, which age implements itself, are refused with `safix::declaration_invalid`.
A recipient of a plugin no table names is refused with `safix::recipient_kind_undeclared`.

```toml
[project]
name = "web"
revision = "1.0"

[age_plugins.tpm]
interactive = false
generate = ["--generate", "--tpm-recipient"]
```

#### `[recovery_keys.<name>]`

One key that opens the declarations naming it in `recoverable_by` and nothing else; the same record as [`flake.safix.recoveryKeys.<name>`](declarations.md#flakesafixrecoverykeys).
`recipient` (string, required) is its public half, in any form a recovery recipient takes.
`note` (string, required) says where the private half is kept, and is written beside the key in the recipient policy.
A name matches `[a-z0-9][a-z0-9_-]*` and may not be a user's, and the recipient may not be one that a user or another recovery key declares.
A key nothing names is reported by `safix check` as a note.

#### `[storage]`

`encrypted`, `plaintext_outputs` and `generator_records` (strings) are the three storage roots, defaulting to `secrets/safix`, `public/safix` and `state/safix/definitions`.
Each is a repository-relative directory, and no two may overlap.

#### `[rotation.<policy>]`

`every` (string, required) is how long a value governed by the policy may live: a positive whole number of hours, days or weeks, written `<n>h`, `<n>d` or `<n>w`.
`warn` (string, optional) uses the same units, for example `warn = "7d"`.
It opens a warning window that long before the deadline without moving the deadline.

#### `[profiles.<profile>]`

Every key of the table is one declaration, written as an inline table or as its own `[profiles.<profile>.<KEY>]` table.
`[profiles.<profile>.defaults]` holds `inherit` (boolean), `required` (boolean) and `default` (string) for the profile.

#### `[scopes.<scope>]`

`secrets` (a non-empty array of keys, none twice) names the declarations a scope selects; `safix run --scope` and `safix env --scope` deliver those alone.
`redact` (boolean) set to `true` masks the scope's values in the output of every `safix run --scope` of it, as `--redact` does; a scope of an extending file replaces the setting of the scope it extends.

## A declaration

| Field | Type | Meaning |
| --- | --- | --- |
| `description` | string | What the value is. Optional, unlike in secretspec. |
| `required` | boolean or table | `true` by default, `false` when a `default` is given; the table form `{ at_least_one = …, exactly_one = … }` makes the declaration a member of presence groups. |
| `default` | string | The value delivered when none is stored. It is committed plaintext. |
| `type` | string | One of the seventeen secret types in [Typed generators](declarations.md#typed-generators). With `generate` it is what is minted; without it, nothing is minted. A conversion type instead delivers part of another declaration's value; see [Certificates and keys](#certificates-and-keys). Any other string is refused with `safix::declaration_invalid`. |
| `generate` | boolean or table | `false`, the default, mints nothing. `true` mints the `type` with its default options. A table holds the type’s options or a [script generator](#script-generators), plus `files`, `runtime_inputs`, `network`, `validation` and `tags`. |
| `prompt` | boolean or table | `true` has `safix run` ask for the value when it is selected and none is stored, and store the answer as `safix set` does. The table `{ type = …, description = … }` chooses between `hidden` (default), `line`, `multiline` and `multiline-hidden`, and has `safix generate` ask as well. `false` turns off a prompt the declaration inherits. |
| `stored` | boolean | `true` by default. `false` stores nothing: `safix run` asks for the value each time it is delivered, hands it to the command alone and forgets it. |
| `as_path` | boolean | Deliver a path to a file holding the value rather than the value. |
| `redact` | boolean | `true` masks the value in the output of a `safix run` that decrypts it; `false` never masks it, even under `--redact` or a scope's `redact = true`. Unset follows the scope and the flag. |
| `composed` | string | A value built from others: `${NAME}` is the value of the declaration whose variable is `NAME`, and `$$` is a literal `$`. |
| `encoding` | string | `base64`, `base64url` or `hex`: how the stored value is decoded before delivery. |
| `extract` | table | `{ format = "json" \| "ini", pointer = … }`: one field of a structured value, read from this declaration's own stored value or, with `from`, from another declaration's. |
| `from` | string | With `extract` or a conversion `type`, the declaration whose value is read. |
| `variable` | string | The environment variable the value is delivered as, overriding the one the key yields. |
| `held_by` | string | The one user who holds the value. |
| `shared_with` | array | Subjects the holder grants a copy to; see [Subjects and grants](#subjects-and-grants). |
| `carried_by` | array | Users who each carry the entry. |
| `shared` | boolean | With `carried_by`, whether the carriers hold one value between them rather than one each. |
| `recoverable_by` | array | Recovery keys, by name in `[recovery_keys]`, that open the value besides those who hold it. |
| `format` | string | On a stored declaration, the ciphertext format: `yaml` (default), `json`, `dotenv`, `ini`, `binary` or `age`. Beside a conversion `type`, the encoding delivered: `pem` (default) or `der`. |
| `sops_key` | string | The key inside the encrypted file; empty selects the whole document. |
| `rotation` | string | A policy of `[rotation]`. |
| `expires` | string | An issuer's expiry date, `YYYY-MM-DD` at midnight UTC, independent of the last write. |
| `automatic_retirement` | table | `{ after = "24h", machine_stores_only = true }` permits [retirement after confirmed deployment](../guides/rotating-secrets.md#finish-deployment) for a generator with `service.retire` and at least one installing machine. You promise no personal installation or manual `get` or `run` depends on the credential. Only when no restart or reload is declared, include `readers_reopen_file = true` to promise every reader reopens the file. |
| `mode`, `owner`, `group` | string | How the installed file lands on a host. |
| `path` | string | Where to install the value instead of its name under the store’s current generation. |
| `needed_for` | string | The phase a system scope installs the value in: `services` (default), `users`, `activation`, `initrd` or `bootloader`. |
| `accept_unencrypted_boot` | boolean | Accepts that the boot loader writes the value to the boot partition, which on most machines is not encrypted. `needed_for = "bootloader"` is refused without it, and any other phase with it, with `safix::declaration_invalid`. |
| `delivery` | string | `link` (default) for a link into the current generation, or `copy` for a regular file. |
| `intermediary` | boolean | Generated for other generators and `composed` values, and delivered to nothing; see [`intermediary`](declarations.md#flakesafixcataloguenameintermediary). |
| `fallback` | array | The mapped store targets a delivery reads the value from, in order, while safix holds none; see [`fallback`](#fallback). |
| `restart_units`, `reload_units` | array | Units to restart or reload when the value changes. |

A declaration that is `composed`, or that reads `from` another, is derived: nothing is stored for it, and it takes no custody or storage field.

A declaration with `prompt` is stored, and takes no `default` and no `generate`; it is required, because a run asks for what it cannot start without.
A declaration with `stored = false` takes no `default`, no `generate`, no `prompt = false`, no custody or storage field and no `rotation`; it may be optional or a member of a presence group, and takes `as_path`, `redact`, `encoding` and `extract` as a stored one does.
Neither is given to a derived declaration, and `[<target>.mappings]` and a mirror's `names` refuse to name one that is not stored.
A profile inherits both fields, so `prompt = false` or `stored = true` in it takes the setting back.
See [Ask for a value when the command starts](../guides/process-delivery.md#ask-for-a-value-when-the-command-starts).

### `fallback`

`fallback` names the stores `safix run`, `safix env` and `safix get` read a value from, in order, while safix holds none.
Each word is a store target, and the target has to have exactly one mapping of this entry, written by hand or expanded from a mirror, whose mode reads the store: `<target>-to-safix` or `two-way`.
The mapping is the address; there is no other way to give one.
For an entry granted with `shared_with` the holder's mapping answers for everyone, for one carried with `shared = true` any carrier's does, and for one each carrier holds a value of, each carrier needs a mapping.

A profile that inherits an entry inherits its `fallback`, and its own placement needs its own mapping; `fallback = []` drops the inherited one.
`default` is delivered only once every store named has said that it holds no such item.
A generated entry, an `intermediary`, a declaration with `stored = false` and a derived declaration take no `fallback`.
`prompt = true` may stand beside it, and a run then asks for the value only when no store holds it; a `prompt` table may not, because `safix generate` fills that entry.

A store may be named only when its answer that an item is not there cannot also mean that the item is there and withheld from you, and when nothing in the repository alone decides who is sent your session.

| Target | May be named | Why |
| --- | --- | --- |
| `keepassxc` | yes | The whole database is listed once it opens; two entries at one path are refused |
| `pass`, `passage` | yes | The entry's own file is looked for, and a directory you cannot read is refused |
| `1password` | yes | `op` names the vault it cannot reach apart from the item it cannot find |
| `age-dotenv`, `ejson` | yes | The file is read whole; a missing or unreadable file is refused |
| `kubernetes` | yes | The cluster answers `Forbidden` before it answers `NotFound` |
| `macos-keychain` | yes | "Not found" is one status of its own, and a keychain file that cannot be opened is refused |
| `setec` | yes | Access is judged before the name is looked for |
| `openbao`, `hashicorp-vault` | yes | A policy denial is a 403 and an absent path a 404; a path or key deleted in its newest version counts as an item without a value where the client still shows it |
| `aws-secrets-manager`, `aws-parameter-store` | yes | A denial has its own code; a secret that exists with no current version is refused |
| `google-secret-manager`, `azure-key-vault` | yes | A denial has its own code |
| `doppler` | yes | The names of the whole config are listed |
| `heroku` | yes | One answer holds every config var of the app, and an app you may not read is refused |
| `sops-file` | no | The file names the key services that open it, and sops would take your cloud session to the ones the file chose |
| `gitlab` | no | The declared `address` picks who is sent your token, and `curl` reads no setting of yours to compare it with |
| `bitwarden` | no | `bw` leaves out the collections you were not granted without saying so |
| `bws` | no | `bws` leaves out the secrets its token was not granted without saying so |
| `lastpass` | no | A restricted shared folder is listed without the items you may not see |
| `protonpass`, `dashlane` | no | The client does not say what it left out |
| `gopass` | no | A mounted store that is missing is not reported |
| `secret-service` | no | A locked KeePassXC database answers a search with no item |
| `passbolt`, `keeper`, `infisical` | no | An item not shared with you is answered as one that does not exist |
| `scaleway-secret-manager` | no | The read is a listing filtered by name |
| `fly`, `cloudflare`, `cloudflare-worker`, `vercel` | no | The service never returns a stored value |

`clan` is not a store target and cannot be named.

#### Who is sent your session

A mapping is a file of the repository, so `run`, `env` and `get` hold every store an entry may be read from to what you chose outside it, before any client is started.

| Target | Who picks the destination | What it is sent | What a fallback needs |
| --- | --- | --- | --- |
| `openbao` | `address`; undeclared, the client's own setting | Your token | A declared `address` equal to `BAO_ADDR`, or to `VAULT_ADDR` where `BAO_ADDR` is absent, as `bao` reads them |
| `hashicorp-vault` | `address`; undeclared, the client's own setting | Your token | A declared `address` equal to `VAULT_ADDR` |
| `setec` | `server` | A request from your tailnet identity, no secret | `server` equal to `SETEC_SERVER` |
| `aws-secrets-manager` | `endpoint`; undeclared, AWS | A signed request: the access key id, a session token where you have one, and a signature, never the secret key | A declared `endpoint` equal to `AWS_ENDPOINT_URL_SECRETS_MANAGER`, or to `AWS_ENDPOINT_URL` where that is absent |
| `aws-parameter-store` | `endpoint`; undeclared, AWS | The same | The same with `AWS_ENDPOINT_URL_SSM` |
| `kubernetes` | Your kubeconfig; `context` picks one of its entries | That context's credential, to that context's server | `KUBECONFIG` naming no file inside the repository |
| `google-secret-manager` | Google; `location` picks a regional host | An access token | A `location` of letters, digits and hyphens |
| `azure-key-vault` | Azure; `vault` picks a host under Key Vault's domain | An access token for Key Vault | A `vault` of letters, digits and hyphens, and no `.azure/config` in the repository above the working directory |
| `doppler` | Your Doppler configuration | Your Doppler token | Nothing more |
| `heroku` | Heroku; the host is always `api.heroku.com` | The token in `HEROKU_API_KEY` | Nothing more |
| `1password` | `op`; `account` picks one you signed in to | Your session, to 1Password or to the Connect server your environment names | Nothing more |
| `keepassxc`, `pass`, `passage`, `age-dotenv`, `ejson`, `macos-keychain` | Nobody: a file on this machine is opened | Nothing | Nothing more |

Two addresses are equal when they differ in nothing but the case of the scheme and host, the scheme's own port and a closing slash.
One that is not equal, or not set, is refused with `safix::fallback_server_unconfirmed`, and no store is contacted, not even one named earlier in `fallback`.
The declared address is never replaced by yours, and no flag waives the comparison: export the variable once you have checked the address, or store the value with `safix sync`, which reaches the declared server without it.

A client whose configuration variable leads into the repository is refused with `safix::fallback_config_in_repository`: `KUBECONFIG`, `BAO_CONFIG_PATH`, `VAULT_CONFIG_PATH`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR` and `DOPPLER_CONFIG_DIR`, for the targets whose client reads them.
Such a file can name a server, and a kubeconfig, an AWS configuration or a Vault configuration can name a program the client runs.

An item that exists and holds no value, or an empty one, ends the run with `safix::fallback_empty`, as `safix sync` refuses to pull an item without a value.
What a run says and records is in [Handing secrets to a process](../guides/process-delivery.md#run-with-a-value-your-team-keeps-elsewhere).

## Certificates and keys

A declaration whose `type` is a conversion type delivers a certificate or key out of the value of the declaration `from` names, in the encoding `format` names.
It is derived, so it takes no custody or storage field, and no `default`, `generate`, `encoding`, `extract` or `composed`; the stored value is unchanged.

| `type` | Delivers | `format` |
| --- | --- | --- |
| `x509_certificate` | The first certificate stored, which is the leaf of a chain in the usual order | `pem` or `der` |
| `x509_certificate_chain` | Every certificate stored, in the order stored | `pem` |
| `x509_issuer_chain` | Every certificate after the first, in the order stored | `pem` |
| `pkcs8_private_key` | The one private key stored, which must be unencrypted PKCS#8 already | `pem` or `der` |

`der` is binary, so it needs `as_path = true`; without it the declaration is refused with `safix::declaration_invalid`.
`pem` is written in 64-column lines ended by LF, without any text that lay around the stored blocks.

The source holds PEM blocks, with LF or CRLF line endings and any text between them, or one DER structure.
A private key beside certificates is never delivered by a certificate type, and key parameters are passed over; any other block beside certificates is refused rather than left out of the chain.
`from` may name a declaration that decodes, extracts or composes its value, but not one that converts, nor an `x509_identity`, which is a PKCS#12 archive; convert the `certificate` or `private_key` output of its generator instead.

What is verified is structure: the label of each block, its base64, and that its bytes are one complete DER structure shaped as a certificate or as a PKCS#8 key.
Signatures, names and validity are not read, and nothing checks that each certificate was issued by the next, so a chain stored root first is delivered root first.
A value that does not convert is refused with `safix::key_unconvertible`, naming what was found and no byte of it.
A key in another structure, such as PKCS#1 or SEC 1, is refused rather than rewritten at delivery; convert it with a generator, or deliver the stored value as it is.

```toml
[project]
name = "web"
revision = "1.0"

[profiles.default]
TLS = { description = "Certificate, issuer chain and private key, as PEM" }
TLS_CHAIN = { type = "x509_certificate_chain", from = "TLS", as_path = true }
TLS_CERTIFICATE_DER = { type = "x509_certificate", from = "TLS", format = "der", as_path = true }
```

`format` has two meanings and no file has to choose between them.
The two sets of names do not overlap, `pem` and `der` were refused everywhere before 0.8.0, and so were the conversion types, so every file 0.7.0 accepts means what it did.
A stored declaration's ciphertext format stays on the stored declaration, and `pem` or `der` on one is refused with `safix::declaration_field_refused`.
A host installs a converted value through [`safix.convertedSecrets`](profile-options.md#safixconvertedsecrets); see [Certificates and keys](../guides/certificates-and-keys.md).

## Script generators

Use a `generate` table with no `type` for a script.
A script writes the entry it belongs to and each further output in `files` under `$out`.
Declare those entries for the same holder.

```toml
[project]
name = "web"
revision = "1.0"

[profiles.default]
SEED = { type = "hex", generate = true }
LABEL = {}

[profiles.default.TOKEN.generate]
script = 'cat "$in/seed/seed" > "$out/token"; cat "$prompts/label" > "$out/label"'
runtime_inputs = [{ command = "cat", package = "coreutils" }]
network = false
dependencies = ["SEED"]
prompts.label = { type = "line", description = "Public label" }
files.LABEL = { secret = false }
validation = 'test -n "$(cat)"'
```

A string in `runtime_inputs` is a command on `PATH` without Nix and a package name with Nix.
Use a pair when they differ: the example needs the command `cat`, which Nix supplies in `coreutils`.
The definition record captures names, not the versions installed on the host.
Network access is off unless granted.

`dependencies` names generators whose outputs the script reads under `$in`.
Each prompt takes a `type`, optional `description` and `persist` (default false).
A persisted prompt names its output; a hidden answer cannot become a public file.
`validation` receives a candidate on standard input and its name in `$out_name`.
Read the pipe to check its contents; its file size does not tell you how many bytes it carries.
See [Generators](../guides/generators.md).

### Changing a credential at its service

`generate.service` applies to a random value, `command`, `ssh_private_key`, `wireguard_private_key`, `rsa_private_key`, `age_identity` or `x509_identity` without prompts or dependencies.
All private parts need the same readers.
Additional outputs such as `PEER_KEY` appear as `$old_peer_key` and `$new_peer_key` in service scripts.
The names are the resolved entry names with hyphens replaced by underscores.
Use distinct names after this substitution.
Use `generator.service` in Nix, with `runtimeInputs` instead of `runtime_inputs`.
List other credentials in `uses` by declaration key (placement name in Nix).
Only service scripts receive the corresponding `$use_<name>` paths, not the generator or its validation script.
Authorities must be held, distinct from each other and from the outputs, committed and free of outstanding rotation.
For a built-in client, set `type` to `postgresql` or `mariadb` inside the service, not on the entry.
Use a `hex` entry with 16 to 48 random bytes (default 32).
Do not set scripts, `network` or `runtime_inputs` on the service.
Set `database.host`, `database.port` and `database.logins` (one or two distinct names).
PostgreSQL accepts `database.name` (default `postgres`); MariaDB requires `database.account` (the exact host pattern in the account grant).
Use lower-case letters, digits and underscores for login and database names, at most 63 characters, with no leading digit.
Stored passwords may contain ASCII letters, digits and `_+=./@%:-` only.
For two logins set `database.administrator`, name its password in `uses`, and declare one encrypted output with `output = "login"`.
An administrator is optional for one login.
See [database rotation](../guides/rotating-secrets.md#rotate-a-database-login-without-a-script) for grants and examples.

For a scripted service, omit `type` and `database`.
`verify` must print `old`, `new` or `both` and exit successfully; `change` installs the candidate, and optional `retire` revokes the previous credential after deployment.
The scripts receive read-once file paths `$old` and `$new`, their own `runtime_inputs` and a separate `network` grant, off by default.
With `create`, the first rotation commits the candidate before contacting the service.
There is no `$old`; return `none` only after verifying absence or `new` if the candidate already works.
After `none` safix calls `create` and requires `new` before promotion.
A generator with network access cannot use `create`: issuance must not precede the commit.
A `command` generator can read `$old`; giving the generator itself network access requires `retire` and permits omitting `change` for server-issued tokens.
See [Rotating secrets](../guides/rotating-secrets.md#change-a-password-at-the-service) for setup, script requirements and recovery.


## Custody

`held_by` names the user whose file holds the value, and `shared_with` grants copies.
`carried_by` names the users who carry it; with `shared = true` they hold one value in one file encrypted to them all, and without it each holds their own.
With exactly one user declared, a declaration naming neither holds its value with that user; with more than one, it is refused.

`recoverable_by` adds [recovery keys](../guides/recovery-keys.md) to whichever of these applies.
It is inherited and overridden apart from the three fields above, so a profile can add a key, or clear one with `recoverable_by = []`, without restating who holds the value.

## Names

A key is spelled like an environment variable, `[A-Z][A-Z0-9_]*`, or like a safix name, `[a-z0-9][a-z0-9_-]*`.
An environment-shaped key is its variable, and its lowercase spelling is its entry name; a safix-shaped key is its entry name, and its uppercase spelling with `-` read as `_` is its variable.
An entry name may not contain `--` or end in `-`.
Two keys that reach one entry name, or one variable, are refused with `safix::declaration_name_collision`.

## Profiles

The `default` profile places each entry under its entry name; any other profile places it under `<entry>--<profile>`, so each profile's value is its own.
A profile other than `default` inherits every declaration of `default`, field by field, unless its `defaults` set `inherit = false`.
A field is taken from the declaration itself, then from the declaration it inherits, then from the profile's `defaults`.
`--profile` or `SAFIX_PROFILE` selects the profile a run reads names in; with one selected, `list` and `check` report that profile alone.

#### `[<target>]` and `[<target>.mappings.<id>]`

One table per store `safix sync` and `safix audit` converge against, holding the target's settings and its mappings.
The keys are those of `flake.safix.<target>` in snake case, with the same defaults and refusals; [Declaration options](declarations.md#keepassxc) describes each.
The table is named by the word `safix sync` takes, except 1Password's, which is `[onepassword]` here and `1password` on the command line.

`[<target>.mappings.<id>]` declares one mapping: `mode`, `safix = { user = …, name = … }`, and the far side under the table's own name, or under `kdbx` in `[keepassxc]`.
The far side holds the address keys below and an optional `fields = { username, url, notes, tags }`, each value a string or `{ entry = "<name>" }`; which fields a target carries is in [Declaration options](declarations.md#the-other-store-targets).
`name` is the entry name a user holds, which for a declaration in a profile other than `default` carries the profile's suffix.

```toml
[project]
name = "web"
revision = "1.0"

[google-secret-manager]
project = "example-production"

[google-secret-manager.mappings.db]
mode = "safix-to-google-secret-manager"
safix = { user = "alice", name = "db-password" }
google-secret-manager = { name = "app-db" }
```

A key in parentheses may be left out.
A setting marked "once mapped" is needed as soon as the target has a mapping, a mirrored one included.

| Table | Settings | Far side | Sample |
| --- | --- | --- | --- |
| `[keepassxc]` | `database`, once mapped; (`group`), (`key_file`), (`yubikey = { slot = …, serial = … }`, whose `serial` may be left out) | `path` | [KeePassXC, pass, Bitwarden and 1Password](../guides/syncing-password-managers.md#in-safixtoml) |
| `[pass]` | (`store`) | `path` | the same |
| `[bitwarden]` | (`server`) | `item`, (`folder`) | the same |
| `[onepassword]` | (`account`) | `vault`, `item`, (`replaces_passkey`, false by default) | the same |
| `[secret-service]` | none | `attributes = { … }`, (`label`) | [Secret Service](../guides/secret-service.md#declare-a-mapping) |
| `[lastpass]` | none | `name` | [LastPass](../guides/lastpass.md#a-mapping) |
| `[protonpass]` | none | `vault`, `title` | [Proton Pass](../guides/proton-pass.md#a-mapping) |
| `[dashlane]` | none | `title` | [Dashlane](../guides/dashlane.md#a-mapping) |
| `[bws]` | none | `project`, `key` | [Bitwarden Secrets Manager](../guides/bitwarden-secrets-manager.md#a-mapping) |
| `[passbolt]` | none | `id` | [Passbolt](../guides/passbolt.md#a-mapping) |
| `[keeper]` | none | `uid` | [Keeper](../guides/keeper.md#a-mapping) |
| `[sops-file]` | none | `file`, `key`, (`format`) | [SOPS files](../guides/sops-files.md#declare-a-mapping) |
| `[age-dotenv]` | `[age-dotenv.files.<name>]` with `path` and (`all_recipients_after_write`) | `file`, `key` | [Age-encrypted dotenv files](../guides/age-dotenv.md#declare-the-file-and-a-mapping) |
| `[gopass]` | none | `path` | [gopass and passage](../guides/gopass-and-passage.md#declare-a-mapping) |
| `[passage]` | (`store`) | `path` | the same |
| `[ejson]` | (`keydir`) | `file`, `key` | [EJSON files](../guides/ejson.md#declare-a-mapping) |
| `[kubernetes]` | `context`, once mapped | `namespace`, `secret`, `key` | [Kubernetes Secrets](../guides/kubernetes.md#declare-a-mapping) |
| `[macos-keychain]` | (`keychain`) | `service`, `account`, (`label`) | [macOS keychain](../guides/macos-keychain.md#declare-a-mapping) |
| `[setec]` | `server`, once mapped | `name` | [setec](../guides/setec.md#declare-a-mapping) |
| `[openbao]` | (`address`), (`namespace`), (`mount`), (`prefix`) | `name`, (`key`) | [OpenBao and HashiCorp Vault](../guides/secret-servers.md#openbao-and-hashicorp-vault) |
| `[hashicorp-vault]` | (`address`), (`namespace`), (`mount`), (`prefix`) | `name`, (`key`) | the same |
| `[aws-secrets-manager]` | (`region`), (`profile`), (`endpoint`), (`prefix`) | `name` | [AWS](../guides/secret-servers.md#aws-secrets-manager-and-parameter-store) |
| `[aws-parameter-store]` | (`region`), (`profile`), (`endpoint`), (`prefix`) | `name` | the same |
| `[google-secret-manager]` | `project`, once mapped; (`location`), (`account`), (`prefix`) | `name` | [Google Secret Manager](../guides/cloud-secret-stores.md#google-secret-manager) |
| `[azure-key-vault]` | `vault`, once mapped; (`subscription`), (`prefix`) | `name` | [Azure Key Vault](../guides/cloud-secret-stores.md#azure-key-vault) |
| `[scaleway-secret-manager]` | `project` and `region`, once mapped; (`profile`), (`prefix`) | `name`, (`path`) | [Scaleway Secret Manager](../guides/cloud-secret-stores.md#scaleway-secret-manager) |
| `[doppler]` | `project` and `config`, once mapped; (`prefix`) | `name` | [Doppler](../guides/doppler-and-infisical.md#doppler) |
| `[infisical]` | `project` and `environment`, once mapped; (`address`), (`path`), (`prefix`) | `name` | [Infisical](../guides/doppler-and-infisical.md#infisical) |
| `[fly]` | none | `app`, `name` | [Fly.io](../guides/fly-secrets.md#declare-a-mapping) |
| `[cloudflare]` | none | `account`, `store`, `name`, (`scopes`) | [Cloudflare Secrets Store](../guides/cloudflare-secrets-store.md#declare-a-mapping) |
| `[cloudflare-worker]` | none | `account`, `worker`, `name` | [Cloudflare Workers](../guides/cloudflare-worker-secrets.md#declare-a-mapping) |
| `[vercel]` | none | (`team`), `project`, `name`, `targets`, (`branch`) | [Vercel](../guides/vercel-environment-variables.md#declare-a-mapping) |
| `[gitlab]` | (`address`), (`prefix`) | `project` or `group`, `key`, (`environment`), (`protected`), (`masked`), (`hidden`) | [GitLab](../guides/gitlab-variables.md#declare-a-mapping) |
| `[heroku]` | none | `app`, `name` | [Heroku](../guides/heroku-config-vars.md#declare-a-mapping) |

A mode a store cannot serve, such as `backup` into `dashlane` or `two-way` with `fly`, is refused by both resolvers.
`[bridge]`, the clan target, is declared in nix alone.

#### `[mirrors.<name>]`

One mirror, as in [Mirrors](declarations.md#mirrors): `users` (array of user names), `names` (array of globs, `["*"]` by default), `scopes` (array of `[scopes]` names narrowing the selection, absent for no narrowing) and one table per target.
Every target above can have one, named as its own table is, holding `mode` and the far side with `{user}` and `{name}` in its strings.
`group` adds the people in a declared group to `users`, including those in nested groups but not machines or services.
Set `users`, `group` or both.

```toml
[project]
name = "web"
revision = "1.0"

[mirrors.team]
users = ["alice", "bob"]
names = ["api-*"]
gopass = { mode = "safix-to-gopass", gopass = { path = "team/{user}/{name}" } }
keepassxc = { mode = "backup", kdbx = { path = "{user}/{name}" } }
```

A mapping or an expanded mirror that a target's rules refuse is refused with `safix::declaration_invalid` when the file is resolved: an undeclared user or a name the user does not hold, a pull or two-way mapping onto a generated entry, two mappings at one address, an address ending in the suffix its target reserves for a companion, such as `.safix-sync-state`, an id that is a target keyword, a field the target cannot carry, and a field sourced from another entry on a target that carries it in an argument vector.
A mirror is refused as well when it names an undeclared user or scope, covers nobody, names no target, or expands to an id a hand-written mapping already has.
In nix the same rules are flake checks; a declaration file has no flake check under its own resolver, so both resolvers refuse at resolution, and with a declaration file in a flake the nix resolver also refuses a nix-declared mapping those rules report.

## Extends

`extends` merges the named files in order, a later one winning and a shared ancestor applied once.
A child's declaration replaces the parent's for the same entry and profile, and a child's scope replaces the parent's of the same name; profile `defaults` merge field by field, `[users]` and `[rotation]` replace per name, a store target's fields and mappings replace per name, a mirror is replaced whole, `[storage]` merges per field, and `[project]` is never inherited.
A later machine, service, group, organization or silo set replaces the earlier record of that name in full, including its recipients or members.
Check the resulting recipient policy with `safix check` before sharing any values.
A missing target, a cycle, a path leaving the repository or a symbolic link below the repository root (including the initial declaration file) is refused with `safix::declaration_extends_unresolvable`.
Use a regular declaration file and write the real path in `extends`.
An explicit `--entry` can name a regular file outside the repository, but that file cannot extend other files.

## What is refused

Each of these is refused with `safix::declaration_field_refused`, naming the field and the reason.

| Field | Why |
| --- | --- |
| `providers`, `ref`, `refs`, `[providers]`, `[defaults]`, a profile's `defaults.providers` | safix is the store, so a declaration names no provider; [`fallback`](#fallback) names the mapped stores a value safix does not hold is read from |
| `[bridge]` | the clan bridge reads a clan flake, which only a nix evaluation can open |
| a user's `carries`, `private`, `shared_with` | custody is declared on each secret |
| `generator` | use `generate.script` |
| `type = "pkcs12"` | safix imports no PKCS#12 archive, because decoding containers other tools wrote has a poor security record; extract the certificate and the key as PEM and store those |
| `credentials` | safix opens no password-protected key or archive, so a declaration binds no password to one |
| `from` with neither `extract` nor a conversion `type` | nothing says what to read from the other declaration |
| `format = "pem"` or `"der"` on a stored declaration | they are the encodings of a conversion `type`; there `format` is the ciphertext format |

Any other unknown field is refused with `safix::declaration_invalid`.

## Differences from secretspec

`description` is optional.

`[project] require_reason` takes `true`, `false` or `"agents"`, and sets the repository's reason level, as `flake.safix.requireReason` does: `always`, `never` or `agents`.
The level in force is the stricter of it and the user's own `[reason] require`, so `require_reason = false` is accepted and means no strengthening; unlike secretspec, it never lowers what the user's config asks for.
Any other value is refused with `safix::declaration_invalid`. See [The access log](../concepts/access-log.md).

Provider vocabulary is refused rather than read, because the value lives in the repository, encrypted.
`extract` without `from` reads the declaration's own stored value, where secretspec reads a provider document.
A conversion type reads PEM or DER, where secretspec reads an `x509_identity`; `type`, `from` and `format` are spelled alike, and secretspec 0.22 refuses these declarations because their source has no such type.
`der` without `as_path` is refused, where secretspec delivers it in base64.
The custody, storage and placement fields above are safix's own, and secretspec does not read them.
secretspec 0.21.1 accepts a file carrying them, and the `[users]`, `[storage]` and `[rotation]` tables, without a warning.
secretspec 0.22 ignores those tables too, warns about each such field in a declaration, twice in one `secretspec get` or `secretspec check`, and refuses `format` unless `type` is `pkcs8_private_key` or `x509_certificate`.
A file with no profile at all is accepted, as the state `safix init` leaves.

## What a declaration file exposes

A `default` is plaintext in the repository and is delivered as the value when nothing is stored.
No refusal and no report quotes one, but `safix.lib.contract` carries it, as it carries every field above, to the verbs that deliver values.
Every other value stays encrypted to the audience its custody names.

## Editor schema

`safix schema declaration-file` prints a JSON Schema for `safix.toml`, read as the JSON form of its TOML document, which is how taplo and editors built on it, such as Even Better TOML, read a TOML file.
Save it beside the file and name it in a `#:schema` comment on the first line:

```console
$ safix schema declaration-file > declaration-file.schema.json
```

```toml
#:schema ./declaration-file.schema.json
[project]
name = "web"
revision = "1.0"

[profiles.default]
API_TOKEN = { description = "The API token" }
```

The schema describes shape only: the tables, the fields each takes, their types, the enumerated values of `type`, `format`, `encoding`, `extract.format` and `resolver`, the name patterns, the shape of a storage root and of `every`, and the fields refused by name above.
A document it accepts can still be refused, because rules that relate one field to another are not expressible in it: custody naming declared subjects, and a declaration naming no holder when more than one user is declared; `from` only with `extract` or a conversion `type`, and `format` as that type takes it; a JSON or INI pointer that fits `extract.format`; the choice between typed and script generators; `composed` references; `rotation` naming a declared policy; scope `secrets` naming declared keys; two keys reaching one entry name or variable; overlapping storage roots; and `extends` targets.
Rules on a single value beyond its pattern are not expressible either: the form of a recipient, and which options a type takes and their bounds.
`safix check` remains the authority on whether a file is accepted.

## Tools

A run under a declaration file finds `sops`, `age`, `git` and `gpg` on `PATH` unless `SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_GIT` and `SAFIX_GPG` name them, and `safix check` notes `sops` or `age` found that way.
The versions the flake's own package pins are the floor this release is tested against: sops 3.13.3, age 1.3.2, git 2.56.0 and GnuPG 2.4.9.
The integration suite also runs against age 1.4.0, whose `age-keygen` mints a hybrid post-quantum identity unless given `-pq=false`; safix names the kind it asks for, so both versions mint the same.

## Worked example

```toml
[project]
name = "web"
revision = "1.0"

[users.alice]
recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000"

[profiles.default]
DB_USER = { description = "Database user", default = "app" }
DB_PASSWORD = { description = "Database password", as_path = true }
DB_HOST = { description = "Database host", required = false }
DATABASE_URL = { description = "Connection string", composed = "postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}/app?x=$$y" }
GITHUB_TOKEN = { required = { at_least_one = "forge" } }
GITLAB_TOKEN = { required = { at_least_one = "forge" } }
SIGNING_KEY = { type = "ssh_private_key", encoding = "base64" }
CONFIG = { description = "Service configuration", format = "binary" }
PORT = { from = "CONFIG", extract = { format = "json", pointer = "/server/port" } }
OWN_FIELD = { extract = { format = "ini", pointer = "/section/key" } }
api-key = { variable = "SERVICE_API_KEY" }

[profiles.production]
DB_HOST = { required = true }
DB_USER = { default = "prod" }

[scopes.database]
secrets = ["DB_USER", "DB_PASSWORD", "DB_HOST", "DATABASE_URL"]
```
