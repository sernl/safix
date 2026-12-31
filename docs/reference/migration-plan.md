---
title: "Migration plan schema"
---

## What this page is for

This page lets you write a migration plan that `safix migrate` accepts, and read the receipt it publishes.
The walk-through that produces one is [Migrating from sops-nix and agenix](../guides/migrating-from-sops-nix-and-agenix.md); the verb itself is in [Command reference](cli/migration-and-installation.md#migrate).

A plan is one JSON object.
Every object in it forbids unknown fields, so a misspelled key is a refusal naming the line and column rather than a field quietly dropped.
Every relative path is resolved against the plan file's own directory.

Both the plan and the receipt are published as JSON Schemas.
`safix schema migration-plan` and `safix schema migrate-receipt` print them, so an editor or a CI job can validate a plan before `safix migrate` reads it.
Both keep their `version` field rather than the `schema` field the reports carry; see [JSON output](json-output.md).

## The plan object

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `version` | number | yes | The schema version; the only accepted value is `1` |
| `sourceIdentities` | object | no | The identities that decrypt the sources; empty by default |
| `targetIdentities` | object | no | The identities that verify the destinations; empty by default |
| `entries` | array | yes | One object per secret to convert; at least one is required |
| `templates` | array | no | One object per public template to carry over; empty by default |
| `receipt` | string | yes | Where the receipt is written |
| `deploymentOutput` | string | for every target but `declared` | Where the generated declaration module is written |
| `deploymentTarget` | string | yes | `"declared"`, `"safix"`, `"sops-nix"` or `"agenix"` |

`deploymentOutput` must name a file whose parent is an existing directory.
An output that already exists is refused rather than replaced.

`declared` lands each value in the entry the repository's own declarations give it, and is described in [Migrating into declared entries](#migrating-into-declared-entries).
The other three write ciphertext files, a declaration module and a receipt at paths the plan names.

## Identities

`sourceIdentities` and `targetIdentities` take the same three fields.
Identities are explicit: ambient keys in the environment cannot satisfy target verification, which is what makes the verification independent of whatever decrypted the source.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `ageKeyFile` | string | no | A file of native age identities |
| `ageSshKeyPaths` | array of strings | no | Private SSH keys native age accepts directly |
| `gnupgHome` | string | no | A GnuPG keyring directory; it must be a directory |

An `ageKeyFile` may be protected by a passphrase, as `age -p` writes one and as agenix-rekey's master identities often are.
safix asks for the passphrase on the terminal once, before any source is read, and only once when the plan names the file as both source and target; it is unlocked the way [every passphrase-encrypted identity file](environment.md#passphrase-encrypted-identity-files) is, and the unlocked identities stay in safix's memory for the run and are written to no file.
Both `age` and `sops` read the sources and the candidates through that file.
A run with no controlling terminal is refused with the identity named, before anything is read.
The receipt records the path the plan named, never the unlocked copy.

An `ageKeyFile` may hold plugin identities (`AGE-PLUGIN-…`), such as `age-plugin-yubikey` or `age-plugin-fido2-hmac` write.
Both age and sops 3.13.3 run the plugin named by the identity, `age-plugin-<name>`, from `PATH`, and the plugin asks for a PIN or a touch itself.
safix adds nothing to that path: a plugin identity is read exactly as an X25519 one is.
The test suite drives that path with a stand-in plugin, `crates/safix/tests/support/age-plugin-stub.rs`, which speaks the age plugin protocol with no device behind it; a raw age migration reads and verifies through it with the real `age`.
The YubiKey and FIDO2 plugins themselves have not been observed in a migration here, because no card is reachable from the test suite.

```json
{
  "sourceIdentities": { "ageKeyFile": "keys/old.txt" },
  "targetIdentities": { "ageSshKeyPaths": ["/home/alice/.ssh/id_ed25519"] }
}
```

## An entry

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | yes | The secret's name, used for the declaration and the output |
| `source` | object | yes | The document to read from |
| `destination` | object | yes | The document to write |
| `recipients` | array of strings | yes | The public recipients of the destination |
| `deployment` | object | yes | The metadata the generated declaration carries |

A name must be nonempty, must carry no control character, and must be a plain relative path component: no absolute path, no `..`, no leading separator.
Entry names and template names share one space, and no two of them — nor their deployment paths — may be equal or nested.

### `source` and `destination`

Both take the same three fields, and all three are required.

| Field | Type | Meaning |
| --- | --- | --- |
| `path` | string | The ciphertext file |
| `format` | string | `"yaml"`, `"json"`, `"dotenv"`, `"ini"`, `"binary"` or `"age"` |
| `key` | string | The slash-separated selection; an empty string selects the whole document |

`binary` and `age` require an empty key, on either side.
A source file must exist; sources are always retained.

### `recipients`

The list must be nonempty and carry no duplicate.
Each entry is one of three shapes.

- A native age recipient: `age1` followed by lowercase letters and digits.
  That is an X25519 recipient or a hybrid post-quantum one (`age1pq1…`).
- An SSH public key.
  Against a destination whose format is not `age`, one carrying a comma is refused.
- `pgp:` followed by an uppercase hexadecimal fingerprint of 40 or 64 characters.

A `pgp:` recipient is refused against a raw age destination.
A raw age destination also refuses a list that mixes hybrid (`age1pq1…`) and classic (X25519 or SSH) recipients, because age cannot encrypt one file to both.

### `deployment`

Every field is optional.
What is absent is left to the deployment target's own default.

| Field | Type | Meaning |
| --- | --- | --- |
| `path` | string | The installed path of the decrypted value |
| `mode` | string | Four octal digits beginning with `0` |
| `owner` | string | The owning account; nonempty |
| `group` | string | The owning group; nonempty |
| `uid` | number | The numeric owner |
| `gid` | number | The numeric group |
| `restartUnits` | array of strings | Units restarted when the value changes |
| `reloadUnits` | array of strings | Units reloaded when the value changes |
| `neededForUsers` | boolean | Install before user creation |

No deployment string may contain a control character.
A unit name must be nonempty, must not begin with `-`, and must be unique within its list.
`owner` together with a nonzero `uid` is refused, and so is `group` together with a nonzero `gid`.

`neededForUsers: true` requires root ownership: `owner` and `group`, where given, must be `root`, and `uid` and `gid` must be zero.

## Templates

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | yes | The template's name, in the same space as entry names |
| `content` | string | yes | The public template text |
| `deployment` | object | yes | The same metadata an entry's deployment carries |

A template references a secret's runtime value as `<safix:secret-name>`.
Each reference must name an entry of this plan that is not an early-user output.
An unterminated placeholder is refused, as is a control character in the content.

A template may not itself be an early-user output.

```json
{
  "templates": [
    {
      "name": "grafana-env",
      "content": "GF_SECURITY_ADMIN_PASSWORD=<safix:grafana-admin-password>\n",
      "deployment": { "mode": "0400", "restartUnits": ["grafana.service"] }
    }
  ]
}
```

## What each deployment target refuses

Unsupported target semantics are refused rather than dropped, so a plan never publishes a declaration that carries less than it says.
A refusal about one entry or template begins with its `name`, as in `api-token: agenix deployment does not support restartUnits or reloadUnits`, so a plan with many entries says which one to fix; a refusal about an output path begins with that path.

`agenix` requires whole-document raw age destinations: the format must be `age` and the key must be empty.
It supports no `restartUnits`, no `reloadUnits` and no templates — select `safix` or `sops-nix` to preserve them.
A root-owned entry with `neededForUsers: true` is published without the field, because agenix installs every secret before users are created; the receipt still records it.
That holds on each way NixOS creates users.
With the default activation scripts, agenix 0.18.0's `modules/age.nix` makes `users` depend on `agenixInstall` through `users.deps`.
With `systemd.sysusers.enable` or `services.userborn.enable`, which the same file reads into `sysusersEnabled`, `agenix-install-secrets.service` is ordered `before` `systemd-sysusers.service`, and under userborn that name is one of the `aliases` of `userborn.service` in the pinned nixpkgs' `nixos/modules/services/system/userborn.nix`.
A NixOS 26.11 machine with agenix 0.18.0, `services.userborn.enable`, `users.mutableUsers = false` and a user whose `hashedPasswordFile` is a root-owned agenix secret was observed to finish `agenix-install-secrets.service` before userborn started and to boot with that hash in `/etc/shadow`.
Every agenix entry names a group: `group`, else `gid`, else the group agenix 0.18.0 defaults to for the entry's owner, else `0` when no owner is given.
The declarations are written for agenix 0.18.0 or later.

`sops-nix` supports no raw age destination.
A keyed destination additionally cannot carry a value that is not valid text, or an intentionally empty one: safix's keyed byte envelope is not something native sops-nix decodes, so those values need a whole binary destination.
A JSON destination whose key is nested with `/` needs sops-nix at or after commit `311ef94` (2026-10-09); earlier sops-nix fails at activation with "does not refer to a dictionary".
A destination encrypted to an SSH public key opens only with `sops.age.sshKeyFile` or `sops.age.sshKeyCmd` set, which exist from sops-nix commit `59705de` (2026-11-06) on; `sops.age.sshKeyPaths` converts the key to a native age identity, which does not match an SSH recipient, and the generated declarations set neither.

`safix` accepts every shape above.
Its one extra rule is that an early-user secret's mode, where given, must grant owner-only permissions.

## How a plan is executed

Each entry is prepared as a private candidate: the source is decrypted under `sourceIdentities`, the candidate is encrypted to `recipients`, and the candidate is then decrypted again under `targetIdentities` alone and compared with the source byte for byte.
A mismatch refuses the run with sources retained and nothing published.

Only after every candidate has verified are the ciphertexts, the declaration module and the receipt published together.
A recoverable error rolls back new outputs, and an interruption between two steps rolls the run back the same way and exits with the signal's own status.
What a killed process leaves is described by the journal below, and the retained sources remain the recovery path on every path.

## The receipt

The receipt is a JSON object written at `receipt`.

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | number | `1` |
| `verification` | string | `"independent-target-decryption-byte-equal"` |
| `sourceRetained` | boolean | `true` |
| `deploymentTarget` | string | The target the plan named |
| `deploymentOutput` | string | The published declaration module's path |
| `sourceIdentities` | object | The identities the sources were read under |
| `targetIdentities` | object | The identities the destinations were verified under |
| `entries` | array | One object per entry |
| `templates` | array | The templates, as the plan declared them |

Each entry of `entries` carries `name`, `source`, `destination`, `recipients`, `deployment` and its own `verification`, with the resolved absolute paths rather than the ones the plan wrote.

## The journal

The journal is a JSON object written at the receipt's path plus `.journal`, before the first output lands, and rewritten after each output is published.
It is removed once the receipt is published, so a completed migration leaves none and the file's presence is the whole meaning of "interrupted".

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | number | `1`; a journal stating another version is refused |
| `planDigest` | string | A digest of the plan's bytes and its canonical directory, so the same JSON at another path is a different plan |
| `plan` | string | The plan's canonical path |
| `staging` | array of strings | The private staging directories the run created |
| `outputs` | array | One object per output already published |

Each object of `outputs` carries `path`, `kind` — `ciphertext`, `declarations` or `receipt` — the `device` and `inode` the file was created with, and the `sha256` of its bytes.
The identity says the file is the one the run created, and the digest says its bytes are the ones the run verified.

Unknown fields are forbidden here as they are in the plan.
No plaintext and no digest of plaintext is recorded: `sha256` covers published ciphertext and public output.

## Migrating into declared entries

With `deploymentTarget` set to `declared`, a value lands in an entry the repository already declares, in `flake.safix` or in `safix.toml`, rather than in a file the plan names.
The run discovers the repository from the working directory, as every other verb does, and honours `--entry` and `--profile`.

An entry's `destination` names one field:

| Field | Type | Meaning |
| --- | --- | --- |
| `user` | string | The person who holds the entry; the entry's `name` is the name they hold it under |

`recipients` is the audience the value is expected to reach, and it must equal the audience the declarations give the entry's file, key for key; an SSH key is compared by its type and key, without its comment.
A difference is refused with the keys the declarations add and the keys they lack, because a migration that silently widened or narrowed an audience would change who can read a value.
`deployment`, `templates` and `deploymentOutput` are refused: where a declared entry lands on a host is the declarations' own business.
An entry whose declaration is public, or names a file the vault cannot reach, is refused.

Every source is decrypted under `sourceIdentities`.
Each value is written into a candidate of its declared file, exactly as `safix set` writes one, and every candidate is read back under `targetIdentities` and compared with its source byte for byte.
Only when every candidate has verified are they moved into place, their definition stamps recorded, the receipt published and the whole change committed in one commit, `chore(safix): migrate N entries from <plan file>`, whose message names no value.
A failure at any step before that commit puts every file back as it was, removes what the run created and unstages what it staged; nothing is published and no journal is written, so there is nothing to resume or abandon, and `--abandon` refuses such a plan.

An entry that already holds exactly the source's value is reported as already held and left untouched; one that holds a different value is refused, because the two values disagree and safix does not choose between them.
A plan whose receipt already exists is refused.
Sources are retained on every path.

The receipt of a declared migration carries no `deploymentOutput` and no `templates`.
Each of its entries carries `name`, `source`, `recipients`, `verification`, an `outcome` of `migrated` or `already-held`, and a `destination` of `user`, `file` (relative to the vault), `key` and `format`.

## Generating a plan

`safix migrate plan` reads another tool's configuration and writes a declared plan and the declarations it lands in.
It decrypts nothing.

```sh
safix migrate plan --from agenix --rules secrets.nix --subjects subjects.toml --out migration/
```

| Option | Meaning |
| --- | --- |
| `--from` | `agenix`, `agenix-rekey` or `sops-nix` |
| `--out` | An existing directory; `plan.json`, `declarations.nix` and `declarations.toml` are written into it, and any of them that exists is refused |
| `--rules` | agenix's rules file, `agenix-rules.nix` or the older `secrets.nix`; required with `--from agenix` |
| `--hosts` | A Nix file evaluating to an attribute set of host name to a value with a `config`, such as `nixpkgs.lib.nixosSystem` returns |
| `--flake` | A local flake directory whose `nixosConfigurations` and `darwinConfigurations` are read; given instead of `--hosts` |
| `--sops-config` | sops's `.sops.yaml`, read for its key anchors, which a refusal names beside an unknown key |
| `--subjects` | The subjects file naming each public key |
| `--holder` | The person who holds an entry several people can open, or one no person can; for agenix-rekey, the person the master identities belong to |
| `--rename` | `<source>=<name>`, repeatable: the entry name for the source a refusal labels `<source>` |
| `--source-identity` | Repeatable: the identity files the plan decrypts the sources with |
| `--target-identity` | Repeatable: the identity files the plan verifies with; the source identities when absent |

What each tool contributes:

- agenix: every path in the rules file with its `publicKeys`; with hosts, each enabled `age.secrets` entry names the value it reads and carries its `path`, `mode`, `owner` and `group`.
  A rules path no host reads is named after its file, without `.age`.
- agenix-rekey: each host's `age.rekey.hostPubkey`, `masterIdentities`, `extraEncryptionPubkeys` and `storageMode`, and each `age.secrets` entry with a `rekeyFile`, which is the source.
  The audience is the master identities, the extra keys and every host declaring the secret, less the hosts where it is `intermediary`.
- sops-nix: each host's `sops.secrets`, with the source `{sopsFile, format, key}` and the audience read from the SOPS file's own metadata; `restartUnits` and `reloadUnits` carry over, and `neededForUsers = true` becomes `neededFor = "users"`.

Every key has to become a subject:

- a key the subjects file names is that user or machine;
- an agenix-rekey `hostPubkey` is the machine named after the host;
- a master identity's key, read from `pubkey`, from the identity file's `# public key:` or `# Recipient:` comment, or from `age-keygen -y`, belongs to `--holder`, and `extraEncryptionPubkeys` become the holder's recovery recipients;
- names that share a key are one subject, under the first name, and the others are reported;
- a key claimed by a person and a machine at once is refused, and so is a key nothing names, listed with every secret that uses it.

The subjects file is TOML:

```toml
[users.alice]
keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL0idNvgGiucWgup/mP78zyC23uFjYq0evcWdjGQUaBH"]

[machines.web]
key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPJDyIr/FSz1cJdcoW69R+NrWzwGK/+3gJpqD1t8L2zE"

[groups.admins]
members = ["alice", "bob"]
```

A person's first key that is neither a card nor a plugin key becomes their `recipient` and the rest become recovery recipients; a person named only by card or plugin keys is refused.
Every age plugin a key belongs to, other than the card plugin, is declared in `flake.safix.agePlugins` or `[age_plugins]`, as interactive unless a machine's own key belongs to it.
A machine has one key.
Each entry is held by `--holder` when that person can open it, else by the one person who can, else by the first of them in name order, which the report states; an entry no person can open is refused unless `--holder` is given, which adds that person to its audience.
Every other subject is granted the entry, and a group whose members are all in the audience, two of them or more as grantees, is granted in their place.
A person whose further keys the subjects file names is encrypted to all of them, and the report lists each key that widens an audience this way.

A name has to fit safix's alphabet (lower-case letters, digits, `_` and `-`, starting with a letter or digit); one that does not, and two sources reaching one name, are refused with the `--rename` that fixes them.
Two hosts that place one secret differently are refused.

agenix's `symlink = false` is declared as `delivery = "copy"`, and an agenix-rekey generator's `tags` as the safix generator's `tags`.

What is not carried is reported, and written as a comment beside the entry:

- agenix's `armor` (safix writes binary raw age);
- a `path`, `mode`, `owner` or `group` equal to the tool's default, and a `uid` or `gid`, which have to be named as an account and a group;
- agenix-rekey's derived files: with `storageMode = "local"` the rekeyed files under `localStorageDir`, and with `"derivation"` the cache, are neither migrated nor deleted;
- agenix-rekey generator `dependencies`, which its built-in generators do not read and a typed safix generator does not take, a generator script, and a generator that is none of the built-ins;
- sops-nix templates without public content, a declared target machine or a mapping for each placeholder to a service-phase entry on that machine.

agenix-rekey's built-in generators map to typed ones:

| agenix-rekey | safix |
| --- | --- |
| `alnum` (`pwgen -s 48 1`) | `password`, `length = 48`, `charset = "alphanumeric"` |
| `base64` (`openssl rand -base64 32`) | `base64`, `bytes = 32` |
| `hex` (`openssl rand -hex 24`) | `hex`, `bytes = 24` |
| `passphrase` (`xkcdpass --numwords=6`) | `passphrase`, `words = 6`, `separator = " "`, with words from the BIP-39 English list |
| `dhparams` (`openssl dhparam 4096`) | `dhparams`, `group = "generated"`, `bits = 4096` |
| `ssh-ed25519` | `ssh_private_key`, `algorithm = "ed25519"`, without the `<host>:<name>` comment |

`declarations.toml` includes machine and group grants, paths and the public templates that can be mapped to a machine.
The report and a `Partial` comment identify each omitted template.
If the declarations cannot be resolved as TOML, the report explains why the file was withheld.
The source identities default to agenix's `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`, to agenix-rekey's master identity files, and to the age key file sops reads; every identity is written to the plan as an absolute path.

### What is evaluated, and how

The rules file, a hosts file and a flake are Nix, and evaluating Nix runs its author's code with the evaluating user's rights.
safix evaluates each one only for a projection of names, files, placements and public keys, and never decrypts anything while it does:

- The rules file is evaluated by `nix-instantiate --eval` with `restrict-eval` set, an empty search path and `NIX_PATH` removed: it may read files under its own git repository, or its own directory outside one, and nothing else, and may fetch nothing.
  This is stricter than agenix, which evaluates the same file unrestricted.
- A hosts file is evaluated by `nix-instantiate --eval` with nix's defaults, because a host configuration imports nixpkgs from wherever its author keeps it: it can read the search path and the environment, as `nixos-rebuild` evaluating the same file can.
- A flake is evaluated by `nix eval` in nix's pure flake mode, exactly as every other safix command evaluates the repository's own flake (see [Threat model](../concepts/threat-model.md)).
  A file the evaluation names as a store copy is mapped back to the same relative path in the flake's repository when the two hold the same bytes; otherwise the store copy is the source.

Path values are projected with `toString`, so nothing is copied into the store by the projection itself.
