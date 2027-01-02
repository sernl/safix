---
title: "Declaration options"
---

## What this page is for

This page lets you look up every option under `options.flake.safix`, the declarations safix reads, with its type, its default and what it means.

Each option appears once, grouped by the record it belongs to.
A placeholder attribute name is written `<name>`, and `<subject>` stands for a person, a machine, a service, a group, an organization, or the owner of a machine.

Profile options live in [Profile options](profile-options.md).
The vocabulary these records are built from is in [The model](../concepts/model.md).

## The records

#### `flake.safix.catalogue`

*Type:* attribute set of entries. *Default:* `{ }`.

The secret catalogue: one definition per secret more than one person may hold, selected by name in a person's `carries`.

#### `flake.safix.users`

*Type:* attribute set of people. *Default:* `{ }`.

Who holds what: safix's own custody record, deliberately not a consumer's user registry and never reading one.

#### `flake.safix.signing`

`required` defaults to `false`.
Set it to `true` and give each signer a public SSH key in `users.<name>.signingKey` or `signing.signers.<name>.key`.
Limit a key to logical directories with `users.<name>.signingDirectories` or `signing.signers.<name>.directories`.
Leave at least one signer unrestricted for [roster changes](../guides/signing.md).

#### `flake.safix.declarationFile`

*Type:* null or path. *Default:* `null`.

A `safix.toml` this flake reads, translated into `users`, `catalogue`, `storage` and `rotation` beside whatever the flake declares in nix.
The same file serves a project with no nix through the resolver built into `safix`, and a flake check holds the two resolvers to one answer; see [Declaration file](declaration-file.md).

When a flake or `mkVault` sets `declarationFile`, the editing commands read `safix.lib.declarationSources` (`declarationSources` on the result of `mkVault`).
It gives the source root and file path, then the defining files and field names for each user, group and catalogue entry, not their values.
It is absent when no file is set.
If the command cannot tell where a record came from, update the safix input or edit the declaration by hand.

`enroll`, `group` and `rotation` follow `extends` to the file that declares the person, group or profile entry in force.
They refuse an edit outside the repository or a record defined in both nix and the file.
`adduser` writes a new person in the selected TOML file unless the project also declares people in nix.
In that case it announces that it will use `safix/users/<name>.nix`, as it does for nix alone.

#### `flake.safix.requireReason`

*Type:* one of `"never"`, `"agents"`, `"always"`. *Default:* `"never"`.

How strictly this repository asks for a reason before `get`, `view`, `edit`, `run`, `env`, the secretspec provider endpoint or `identity backup` reveals a value: `"agents"` when a coding agent is detected, `"always"` from every caller, `"never"` for no requirement of its own.
Several definitions merge to the strictest, and a `safix.toml` contributes one through `[project] require_reason`.
The level in force is the stricter of this and the `[reason] require` of the person running safix, so `"never"` here lowers nothing; see [The access log](../concepts/access-log.md).

#### `flake.safix.machines`

*Type:* attribute set of machines. *Default:* `{ }`.

The machines an audience may name, each with the recipient its system scope already decrypts with, its owner and its tags.

#### `flake.safix.services`

*Type:* attribute set of services. *Default:* `{ }`.

The services an audience may name, each with the machines it runs on, its owner, and the unix user and group its landed entries belong to.

#### `flake.safix.groups`

*Type:* attribute set of groups. *Default:* `{ }`.

The groups an audience may name, each a set of subjects whose membership lives in one place.

#### `flake.safix.organizations`

*Type:* attribute set of organizations. *Default:* `{ }`.

The organizations an audience may name, each holding its own recovery custody and naming the people who scaffold for it.

#### `flake.safix.recoveryKeys`

*Type:* attribute set of recovery key records. *Default:* `{ }`.

Keys that open the entries naming them in [`recoverableBy`](#flakesafixcataloguenamerecoverableby) and nothing else.
A key holds no entry, cannot be granted to or put in a group, and installs nowhere; one no entry names changes nothing.
Naming one key from entries on two sides of a silo set is refused, because whoever holds it would read both.
Written in `safix.toml` as [`[recovery_keys.<name>]`](declaration-file.md#recovery_keysname).
See [Recovery keys](../guides/recovery-keys.md).

#### `flake.safix.recoveryKeys.<name>.recipient`

*Type:* string. *No default.*

The public half of the key: an age recipient, an SSH public key, a PGP fingerprint written `pgp:<FINGERPRINT>`, or a recipient of a card or a declared plugin.
A recipient that a person, a machine, an organization or another recovery key declares is refused.

#### `flake.safix.recoveryKeys.<name>.note`

*Type:* lines. *No default.*

Where the private half is kept and who can reach it, written beside the key in the recipient policy.
An empty note is refused.

#### `flake.safix.silos`

*Type:* attribute set of silo sets. *Default:* `{ }`.

Named sets of groups that no one file's audience may span.

#### `flake.safix.rotation`

*Type:* attribute set of rotation policies. *Default:* `{ }`.

Named rotation policies: how long a class of values may live.
An entry opts in by naming one in its own `rotation` field, and an entry naming a policy declared nowhere here is refused at evaluation.

#### `flake.safix.rotation.<name>.every`

*Type:* an interval as a positive whole number of hours, days or weeks: `<n>h`, `<n>d` or `<n>w`. *No default.*

How long a value this policy governs may live after its last write.
One declaration decides the deadline of every entry naming the policy, so shortening an interval moves all of them at the next evaluation and no entry is edited.

#### `flake.safix.rotation.<name>.warn`

*Type:* null or a positive interval in the units of `every`. *Default:* `null`.

With `warn = "7d";`, `check` and `list` warn during the last week before rotation.
The deadline does not move.

#### `flake.safix.extraGovernedFiles`

*Type:* list of strings. *Default:* `[ ]`.

Encrypted files a consumer wants governed that no declaration implies, as repository-relative paths that a generated rule already covers.

#### `flake.safix.onboardingHook`

*Type:* null or shell lines. *Default:* `null`.

A shell fragment `safix adduser` runs after the person's declaration and the regenerated policy are committed, receiving their name, their recipient and every `--host` given.
A `safix` output that leaves it out is read as `null`.

#### `flake.safix.enrollHook`

*Type:* null or shell lines. *Default:* `null`.

A shell fragment `safix enroll` runs after the card's identity, its recipient and the regenerated policy are committed, receiving the person's name, the card's serial and its age recipient.
A `safix` output that leaves it out is read as `null`; one that declares it and fails to evaluate is refused with `safix::enroll_hook_unreadable` before the card changes.

#### `flake.safix.agePlugins`

*Type:* attribute set of plugin records, keyed by plugin name. *Default:* `{ }`.

The age plugins a recipient here may name, by the name its recipients carry: `age1<name>1…`, encrypted to and decrypted by `age-plugin-<name>` from `PATH`.
A plugin runs with your identity on every write to every audience naming it, so the set is declared rather than found, and a recipient of a plugin not named here is refused with `safix::recipient_kind_undeclared`.
The card plugin, `yubikey`, is built in and cannot be redeclared; nor can `pq`, `tag` and `tagpq`, which age implements itself.
Written in `safix.toml` as [`[age_plugins.<name>]`](declaration-file.md#age_pluginsname); the declared set with the card plugin beside it is published as `flake.safix.lib.agePlugins`.

#### `flake.safix.agePlugins.<name>.interactive`

*Type:* boolean. *Default:* `true`.

Whether decrypting with this plugin's keys needs a person present: a touch, a PIN, a fingerprint.
An interactive plugin's recipient is refused as a person's or a machine's own recipient with `safix::hardware_recipient`, because activation decrypts with that one unattended; it belongs among `recoveryRecipients`.

#### `flake.safix.agePlugins.<name>.generate`

*Type:* null or list of strings. *Default:* `null`.

The arguments `age-plugin-<name>` is run with to print a new identity on standard output, which is what `safix enroll <user> --plugin <name>` runs when it is given neither `--identity` nor `--recipient`.
safix reads that output and prints it nowhere.
`null` when the plugin makes identities some other way.
See [Hardware keys](../guides/hardware-keys.md#other-age-plugins).

#### `flake.safix.lib`

*Type:* attribute set. *Read-only, no default.*

The resolution helpers, maps and generated policy this module derives from the declared records; every value in it is a projection of what a consumer declared.

## Delivery to a process

What an entry promises the process it is delivered to, declared once per entry rather than per holder.
These options mean what `[profiles.default]` and `[scopes]` of a [declaration file](declaration-file.md) mean, are judged by the same rules and refused with the same refusals, and are projected into `flake.safix.lib.contract` in the same shape; a flake check holds the two forms to one contract.
An entry is keyed by its entry name or by its variable, as a declaration file's key is.

Declaring none of them leaves the contract empty, as it was before these options existed: every entry is required, has no description and no scope, and takes the variable its name yields.
They are refused beside `flake.safix.declarationFile`, whose file declares its delivery itself.
A default value, and the type of an entry nothing generates, are declared only in a declaration file.
A conversion type is the exception: `flake.safix.delivery.entries.<name>.type` declares it here.
In nix an entry's generator, with its type, is `flake.safix.users.<name>.private.<entry>.generator`.

#### `flake.safix.delivery.entries`

*Type:* attribute set of delivery declarations. *Default:* `{ }`.

An entry stored here names a placement some user holds under `users` or `catalogue`, and one no user holds is refused.
A `composed` entry, or one extracted or converted `from` another, is derived and names no placement.

#### `flake.safix.delivery.entries.<name>.variable`

*Type:* null or string. *Default:* `null`.

The environment variable the value is delivered as, `[A-Za-z_][A-Za-z0-9_]*`; `null` takes the one the entry name yields.

#### `flake.safix.delivery.entries.<name>.description`

*Type:* null or string. *Default:* `null`.

What the value is, shown by `safix list` and `safix check`.

#### `flake.safix.delivery.entries.<name>.required`

*Type:* null, boolean, or `{ atLeastOne; exactlyOne; }` lists of presence groups. *Default:* `null`.

Whether a delivery selecting the entry is refused when it holds no value; `null` is required.
Presence groups make the entry optional on its own and refuse a group with no member present, or with more than one under `exactlyOne`; a group needs two members and one mode.

#### `flake.safix.delivery.entries.<name>.asPath`

*Type:* null or boolean. *Default:* `null`.

Whether the value is delivered as the path of a file holding it rather than as itself; `null` is `false`.

#### `flake.safix.delivery.entries.<name>.redact`

*Type:* null or boolean. *Default:* `null`.

Whether `safix run` masks the value in its command's standard output and standard error: `true` masks it in every run that delivers it, `false` never masks it, even under `--redact` or a scope's `redact`, and `null` follows the scope and the flag.
See [Mask values in what the command prints](../guides/process-delivery.md#mask-values-in-what-the-command-prints) for what masking covers and what it does not.

#### `flake.safix.delivery.entries.<name>.prompt`

*Type:* null, boolean, or `{ type; description; }`. *Default:* `null`.

Whether `safix run` asks for the entry's value when it is selected and none is stored; the answer is stored and committed as `safix set` stores one.
The entry has to be held by someone, required, without a `default`, and minted by no generator but one that persists a prompt of the entry's name.
The table form is accepted only beside `stored = false`, where `type` is one of the types a generator's prompt takes and `description` defaults to the entry's; a stored entry declares its prompt's type on [its generator](#flakesafixcataloguenamegeneratorprompts).

#### `flake.safix.delivery.entries.<name>.stored`

*Type:* null or boolean. *Default:* `null`.

`false` declares an entry nothing stores: `safix run` asks for its value each time it is selected or read by a `composed` entry, and hands it to the command alone.
Such an entry takes no `default` and `prompt = false`, and is refused when a user holds an entry of the name or a mapping names it; `null` is `true`.

#### `flake.safix.delivery.entries.<name>.composed`

*Type:* null or string. *Default:* `null`.

A template of `${VARIABLE}` references to other entries of the profile, with `$$` for a literal `$`.
A composed entry sets no `encoding` or `extract`, and a reference to no entry, a malformed template or a cycle is refused.

#### `flake.safix.delivery.entries.<name>.encoding`

*Type:* null or one of `"base64"`, `"base64url"`, `"hex"`. *Default:* `null`.

How the stored value is decoded before delivery.

#### `flake.safix.delivery.entries.<name>.extract`

*Type:* null or `{ format; pointer; from; }`. *Default:* `null`.

The field of a structured value delivered instead of the whole value: `format` is `"json"` with a JSON pointer, or `"ini"` with `/section/key`.
`from` names the entry whose value is read, which makes this entry derived; `null` reads the entry's own value.
An entry `from` names that the profile does not declare, or a cycle through `from` and `composed`, is refused.

#### `flake.safix.delivery.entries.<name>.type`

*Type:* null or one of `"x509_certificate"`, `"x509_certificate_chain"`, `"x509_issuer_chain"`, `"pkcs8_private_key"`. *Default:* `null`.

The certificate or key delivered out of the value of the entry `from` names, which makes this entry derived.
[Certificates and keys](declaration-file.md#certificates-and-keys) says what each type delivers and what is refused.

#### `flake.safix.delivery.entries.<name>.from`

*Type:* null or string. *Default:* `null`.

The entry a conversion `type` reads.
An extraction names its source as `extract.from`, and an entry setting both is refused.

#### `flake.safix.delivery.entries.<name>.format`

*Type:* null or one of `"pem"`, `"der"`. *Default:* `null`, which is `"pem"`.

The encoding a conversion `type` is delivered in; `"der"` is for one certificate or key and needs `asPath = true`.
An entry's ciphertext format is [`format`](#flakesafixcataloguenameformat) on the entry itself, and naming one here is refused.

#### `flake.safix.delivery.scopes`

*Type:* attribute set of `{ secrets; redact; }`. *Default:* `{ }`.

Named selections for `safix run --scope` and `safix env --scope`: `secrets` lists entries of `delivery.entries`, each once and at least one, and `redact = true` masks the scope's values in every `safix run --scope` of it.

## Storage roots

Evaluation refuses a root that is empty, absolute, ends in `/` or carries a `..` component, and refuses any two of the three that are equal or nested.
See [Storage layout](../concepts/storage-layout.md).

#### `flake.safix.storage`

*Type:* a submodule. *Default:* `{ }`.

Where safix keeps the three trees it places files in, as three independent repository-relative roots whose defaults are today's spelling, so that leaving this unset changes nothing.

#### `flake.safix.storage.encrypted`

*Type:* string. *Default:* `"secrets/safix"`.

The repository-relative directory holding every ciphertext document safix places, one file per distinct audience in a directory named for that audience.

#### `flake.safix.storage.plaintextOutputs`

*Type:* string. *Default:* `"public/safix"`.

The repository-relative directory holding generator outputs declared `secret = false`, written in the clear so a nix module can read one at evaluation.

#### `flake.safix.storage.generatorRecords`

*Type:* string. *Default:* `"state/safix/definitions"`.

The repository-relative directory holding every per-value plaintext record: a digest of the generator definition that minted the value, and the unix seconds it was created and last updated.

## The vault

#### `flake.safix.vault`

*Type:* null or a submodule. *Default:* `null`.

A separate repository every ciphertext document, generated public value and generator definition record moves to, in place of this flake's own source; the recipient policy never moves.

#### `flake.safix.vault.root`

*Type:* path. *No default.*

The repository every audience file's ciphertext, public value and definition record resolves rooted at, typically a `flake = false` input's own path.

#### `flake.safix.vault.namingKey`

*Type:* string. *Default:* `""`.

At least 64 lowercase hexadecimal characters that every vault-rooted name is a keyed hash of; evaluation refuses a declared vault whose key is unset, shorter, or carries a character outside `[0-9a-f]`.

## An entry

The entry submodule is the value of `flake.safix.catalogue.<name>` and of `flake.safix.users.<name>.private.<name>`, with the same fields and the same defaults in both places.
The paths below name the catalogue form.

#### `flake.safix.catalogue.<name>.format`

*Type:* one of `"yaml"`, `"json"`, `"dotenv"`, `"ini"`, `"binary"`, `"age"`.
*Default:* `"yaml"`.

The ciphertext format; raw age is handled by safix rather than SOPS, and binary and age always store a whole document.

#### `flake.safix.catalogue.<name>.sopsKey`

*Type:* null or string. *Default:* `null`.

The key to read inside the encrypted file; `null` uses the entry's own name for structured formats, an empty string selects the whole document, and binary and age derive an empty key automatically.

#### `flake.safix.catalogue.<name>.mode`

*Type:* string. *Default:* `"0400"`.

The on-disk mode of the decrypted value, matching the secret provisioner's own default.

#### `flake.safix.catalogue.<name>.path`

*Type:* null or a function to a string. *Default:* `null`.

Where the decrypted value is written, as a function of the configuration materializing it; `null` takes the provisioner's own name-derived default.

#### `flake.safix.catalogue.<name>.owner`

*Type:* null or string. *Default:* `null`.

The owning account of the decrypted file, or `null` to leave it to the provisioner; the user-scope materialization refuses an entry that sets it.

#### `flake.safix.catalogue.<name>.group`

*Type:* null or string. *Default:* `null`.

The owning group of the decrypted file, refused at user scope on the same ground as `owner`.

#### `flake.safix.catalogue.<name>.intermediary`

*Type:* boolean. *Default:* `false`.

Whether this value is generated only to be read by other generators and by `composed` values, and delivered to nothing.
An intermediary is not installed by any machine or user profile, is left out of `safix run --all` and `safix env --all`, and is not served by the secretspec provider or `safix credential`; naming it with `--only` or in a scope is refused with `safix::intermediary_not_delivered`.
`safix get` and `safix generate` read and mint it as any other entry.
A grant that puts a machine in its audience is refused at evaluation, because the machine's host key could still decrypt the value nobody installs.
A mirror passes over it, and a mapping that would write it to a store or to clan is refused at evaluation; a mapping that only pulls may fill it.

#### `flake.safix.catalogue.<name>.fallback`

*Type:* list of string. *Default:* `[ ]`.

The store targets `safix run`, `safix env` and `safix get` read this value from, in order, while safix holds none.
Each target has to have exactly one mapping of this entry, or an expanded mirror, whose mode reads the store.
Which targets may be named, and what each answer means, is under [`fallback`](declaration-file.md#fallback); a target that may not be, one with no such mapping, and a `fallback` on a generated or `intermediary` entry are refused at evaluation.
No machine or user profile installs a value this way.

#### `flake.safix.catalogue.<name>.neededFor`

*Type:* one of `"services"`, `"users"`, `"activation"`, `"initrd"`, `"bootloader"`. *Default:* `"services"`.

The phase a system scope installs this value in; a home scope refuses any but `services`.
See [`safix.secrets.<name>.neededFor`](profile-options.md#safixsecretsnameneededfor).
It replaces `neededForUsers`, whose `true` is `"users"`.

#### `flake.safix.catalogue.<name>.acceptUnencryptedBoot`

*Type:* boolean. *Default:* `false`.

The acceptance that the boot loader writes this value to the boot partition, which on most machines is not encrypted.
`neededFor = "bootloader"` is refused without it, and any other phase is refused with it.
See [`safix.secrets.<name>.acceptUnencryptedBoot`](profile-options.md#safixsecretsnameacceptunencryptedboot).

#### `flake.safix.catalogue.<name>.delivery`

*Type:* one of `"link"`, `"copy"`. *Default:* `"link"`.

Whether the installed path is a link into the current generation or a copy, a regular file.
See [`safix.secrets.<name>.delivery`](profile-options.md#safixsecretsnamedelivery).

#### `flake.safix.catalogue.<name>.restartUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units to restart when the installed value changes.

#### `flake.safix.catalogue.<name>.reloadUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units to reload when the installed value changes.

#### `flake.safix.catalogue.<name>.shared`

*Type:* boolean. *Default:* `false`.

Whether the carriers of this entry hold one value between them (one ciphertext whose audience is every carrier) or each hold their own.

#### `flake.safix.catalogue.<name>.generator`

*Type:* null or a generator. *Default:* `null`.

How `safix generate` mints this secret's value, or `null` when the value comes from somewhere this repository cannot compute.

#### `flake.safix.catalogue.<name>.rotation`

*Type:* null or string. *Default:* `null`.

The [`flake.safix.rotation`](#flakesafixrotation) policy deciding how long this value may live, or `null` for a value with no deadline.
The deadline is the entry's last recorded write plus the policy's interval, and an entry with a policy and no timestamp record is due at once.

#### `flake.safix.catalogue.<name>.expires`

*Type:* null or a date string, `YYYY-MM-DD`. *Default:* `null`.

The value expires at midnight UTC as that date begins.
Writing a new value does not move a date set by an external issuer.
Update the date when renewing the value.

#### `flake.safix.catalogue.<name>.automaticRetirement`

*Type:* null or a set. *Default:* `null`.

`automaticRetirement = { after = "24h"; machineStoresOnly = true; };` permits [retirement after confirmed deployment](../guides/rotating-secrets.md#finish-deployment).
`after` is a positive interval in the units of `every`.
`machineStoresOnly = true;` promises no personal installation and no manual `get` or `run` depends on this credential.
The generator must have `service.retire` and at least one machine must install the entry.
If no restart or reload is declared, also set `readersReopenFile = true;` to promise that each client reopens the file.
If either promise is unsafe, use manual retirement instead.

#### `flake.safix.catalogue.<name>.recoverableBy`

*Type:* list of strings. *Default:* `[ ]`.

The recovery keys, by name in [`flake.safix.recoveryKeys`](#flakesafixrecoverykeys), that open this value besides whoever holds it.
Each joins the entry's audience, so the entry lives in a file no entry without the same keys shares.
On a `shared` entry it applies to every carrier.
A public output of a generator may not name one, because it is not encrypted.

#### `flake.safix.catalogue.<name>.sopsFile`

*Type:* null or path. *Default:* `null`.

Refused if set, and declared so that the refusal has a name to attach to: safix derives every entry's file from its audience, and a file chosen by hand would carry recipients no declaration names.

## A generator

The generator submodule is the value of an entry's `generator`.
See [Generators](../guides/generators.md).

#### `flake.safix.catalogue.<name>.generator.script`

*Type:* shell lines. *No default.*

The fragment that produces this generator's output values, running under `bash -euo pipefail` with `runtimeInputs` on PATH, its working directory at a private staging root, and one file written per declared output.

#### `flake.safix.catalogue.<name>.generator.service`

*Type:* null or a table. *Default:* `null`.

Rotate one existing password, passphrase, hex, base64, uuid or command output at its service.
In `safix.toml`, write `generate.service` and use `runtime_inputs` for `runtimeInputs`.
Supply `verify` to report `old`, `new` or `both` and `change` to install the candidate.
Declare `retire` only when both credentials work during deployment.
Without `retire`, `--due` can start a change only with `unattended = true` (default `false`), because clients cannot reconnect until deployment.
Only a command with `retire` can mint over the network, and it can omit `change` if the server issues the token.
Service scripts have their own `network` grant (default `false`) and `runtimeInputs` (default `[]`).
See [Rotating secrets](../guides/rotating-secrets.md) for the retry contract.

#### `flake.safix.catalogue.<name>.generator.runtimeInputs`

*Type:* list of strings. *Default:* `[ "coreutils" ]`.

The nixpkgs attribute names put on PATH while the script runs, as strings because the generator reaches the command as JSON.

#### `flake.safix.catalogue.<name>.generator.network`

*Type:* boolean. *Default:* `false`.

Whether this generator's fragments reach the network; `true` re-shares the network and nothing else, leaving the filesystem confinement in force.

#### `flake.safix.catalogue.<name>.generator.prompts`

*Type:* attribute set of prompts. *Default:* `{ }`.

The values the operator supplies when this generator runs, each readable from the script at `$prompts/<name>` and holding exactly what was typed.

#### `flake.safix.catalogue.<name>.generator.prompts.<name>.type`

*Type:* one of `"hidden"`, `"line"`, `"multiline"`, `"multiline-hidden"`. *Default:* `"hidden"`.

How the operator's input is read: one line without echoing it, one line echoed, or every line until a line reading `EOF`.
`"multiline-hidden"` reads every line without echoing them, twice, each entry ended with Ctrl-D, and the answer is the lines joined by newlines; it is clan's type of the same name.
How each type is read from a stream instead of a terminal is in [Answering prompts without a terminal](../guides/generators.md#answering-prompts-without-a-terminal).

#### `flake.safix.catalogue.<name>.generator.prompts.<name>.description`

*Type:* string. *Default:* the prompt's own attribute name.

What the operator is being asked for, shown at the prompt.

#### `flake.safix.catalogue.<name>.generator.prompts.<name>.persist`

*Type:* boolean. *Default:* `false`.

Whether the answer is also stored, byte for byte, as this generator's output of the same name, before the script runs; clan's `persist`.
The prompt's name must name an output of the generator, which is the entry it is declared on or one of its `files`, or evaluation refuses it.
A generator whose every output is a persisted prompt needs no `script`, and runs nothing in the sandbox.
A `hidden` or `multiline-hidden` answer persisted into an output with `secret = false` is refused, because it would publish in the clear a value read without echo.
In a `safix.toml`, a declaration's `prompt` table is a generator of one persisted prompt; see [Declaration file](declaration-file.md#a-declaration).

#### `flake.safix.catalogue.<name>.generator.dependencies`

*Type:* list of strings. *Default:* `[ ]`.

Other secrets whose plaintext this script reads, each enrolling this generator in the rotation of what it reads.
A bare name is one of the person's own entries or an entry another person granted them through [`sharedWith`](#flakesafixusersnamesharedwithsubjectname), staged at `$in/<generator>/<name>`; the grant, not the dependency, decides that the person may read it.
`<owner>/<name>` names another person's public output, staged at `$in/<owner>/<generator>/<name>`; naming another person's secret this way is refused at evaluation with the grant that would make it readable.
A grantee never runs the owner's generator, and a rotation of the owner's value names each such dependent of another person, with the command that re-derives it, without running it; `safix check` reports it as stale until then.

#### `flake.safix.catalogue.<name>.generator.files`

*Type:* attribute set of generator outputs. *Default:* `{ }`.

Further outputs of the same person this one generator also writes, beside the entry it is declared on.

#### `flake.safix.catalogue.<name>.generator.files.<name>.secret`

*Type:* boolean. *Default:* `true`.

Whether this output is encrypted into the entry's audience file, or written in the clear under the plaintext-output root with no creation rule and readable at evaluation.

#### `flake.safix.catalogue.<name>.generator.validation`

*Type:* null or shell lines. *Default:* `null`.

A fragment that judges a candidate value on standard input before anything is written, with `$out_name` naming which output is being judged.

#### `flake.safix.catalogue.<name>.generator.description`

*Type:* null or string. *Default:* `null`.

What this generator mints, shown by `safix list` and `safix check`.

#### `flake.safix.catalogue.<name>.generator.tags`

*Type:* list of names. *Default:* `[ ]`.

Words `safix generate --tag <tag>` selects this generator by.
Each is a name, `[a-z0-9][a-z0-9_-]*`, and anything else is refused at evaluation.
Tags select which run a generator joins and change nothing it mints, so they are outside the definition digest and editing them asks for no regeneration.

#### `flake.safix.catalogue.<name>.generator.share`

*Type:* null or boolean. *Default:* `null`. *Read-only and hidden.*

Derived rather than authored: true exactly when every entry this generator writes is `shared`, and setting it is refused by name.

#### `flake.safix.catalogue.<name>.generator.type`

*Type:* null or one of the seventeen types below. *Default:* `null`.

The kind of value to mint, or null for a script generator.
A typed generator mints from its type and `options` instead of a script.
A typed generator other than `command` takes no `script`, `prompts`, `dependencies`, `network` or `runtimeInputs`; `command` takes no `script`, `prompts` or `dependencies`.

#### `flake.safix.catalogue.<name>.generator.options`

*Type:* attribute set of strings, integers, booleans or lists of strings. *Default:* `{ }`.

The options of a typed generator, checked against its type at evaluation.
An option the type does not take, `bits` with an algorithm other than `rsa`, and a value outside its bound are refused, naming the entry, the option and the bound.
An option left out takes its default, and the placement carries every default written out, so writing a default and leaving it out are the same declaration.

#### `flake.safix.catalogue.<name>.generator.files.<name>.output`

*Type:* null or string. *Default:* `null`.

The role of a typed generator this output receives, such as `public` for a key's public half.
It is null on a script generator, which writes `$out/<name>` itself.
A role the type does not have, one role named by two outputs, an `output` on a script generator's file, and `secret = false` on `private_key` are refused at evaluation.

## Typed generators

A typed generator mints a value from a type and its options.
The type names, option names, defaults and bounds are secretspec's, so a `safix.toml` written for secretspec reads the same here wherever safix accepts it.

### How each type is minted

| Type | How safix mints it | Needs | Without nix |
| --- | --- | --- | --- |
| `password` | OS random, rejection-sampled over the charset | nothing | yes |
| `passphrase` | OS random, 11 bits per word over the BIP-39 English list | nothing | yes |
| `mnemonic` | OS random entropy with its BIP-39 checksum | nothing | yes |
| `hex` | OS random bytes, lower-case hexadecimal | nothing | yes |
| `base64` | OS random bytes, padded standard base64 | nothing | yes |
| `uuid` | 16 OS random bytes with the version 4 and RFC 9562 variant bits | nothing | yes |
| `wireguard_private_key` | 32 OS random bytes clamped as `wg genkey` clamps; the public half by `age-keygen -y` | `age-keygen` | yes |
| `age_identity` | 32 OS random bytes as a native identity; `hybrid = true` runs `age-keygen -pq` | `age-keygen`, 1.3 or later for `hybrid` | yes |
| `ssh_private_key` | `ssh-keygen -t ed25519`, or `-t rsa -b <bits>` | `ssh-keygen` | yes |
| `rsa_private_key` | `ssh-keygen -t rsa -b <bits> -m PEM`, which writes PKCS#1 | `ssh-keygen` | yes |
| `jwk_private_key` | `ssh-keygen`, re-encoded in process as a JSON Web Key | `ssh-keygen` | yes |
| `openpgp_private_key` | `gpg --quick-gen-key` then `--quick-add-key`, in a home inside the staging root | `gpg` 2.2 or later | yes |
| `command` | the declared command inside the sandbox, its standard output captured | Bash, the declared commands and a sandbox backend | yes |
| `x509_identity` | a reviewed `openssl` script safix ships, inside the sandbox | Bash, OpenSSL 3 or 4, `cp`, `mkdir` and a sandbox backend | yes |
| `dhparams` | an RFC 7919 group by `openssl genpkey -genparam`, or a fresh safe prime by `openssl dhparam` | `openssl` | yes |
| `pkcs12_keystore` | `openssl pkcs12 -export` over other entries, inside the sandbox | `openssl` 3 or later and a sandbox backend | yes |
| `reencoded_private_key` | `openssl pkey` over another entry, inside the sandbox | `openssl` 3 or later and a sandbox backend | yes |

For `command` and `x509_identity`, the [sandbox](../guides/generators.md#the-sandbox) uses programs on `PATH` with the built-in resolver and packages from nixpkgs with the Nix resolver.
For the other types, tools are the ones `SAFIX_AGE_KEYGEN`, `SAFIX_SSH_KEYGEN`, `SAFIX_GPG` and `SAFIX_OPENSSL` name, defaulting to the name on `PATH`.
The last two types run that `openssl` inside the bubblewrap `SAFIX_BWRAP` names, or `bwrap` on `PATH`; on macOS the backend is the system's `sandbox-exec`.
A tool that cannot be started or exits non-zero is refused with `safix::generator_tool_failed`, naming the variable.
A key type checks that its halves belong together before anything is written, and a disagreement is refused with `safix::typed_generator_mismatch`.
The memory of a tool that mints a value is the tool's, outside the zeroing safix applies to its own buffers; files the tool writes stay inside the staging root and are shredded with it.

### Options, defaults and bounds

| Type | Options (default) | Bounds safix enforces |
| --- | --- | --- |
| `password` | `length` (32), `charset` (`alphanumeric`) | `length` 1 to 4096; `charset` `alphanumeric` or `ascii` |
| `passphrase` | `words` (7), `separator` (`-`) | `words` 6 to 32; `separator` non-empty, no control characters |
| `mnemonic` | `algorithm` (`bip39`), `words` (24), `language` (`english`) | `algorithm` only `bip39`; `words` one of 12, 15, 18, 21, 24; `language` only `english` |
| `hex`, `base64` | `bytes` (32) | 1 to 4096 |
| `uuid` | none | |
| `command` | `command` (required) | non-empty |
| `rsa_private_key` | `bits` (2048) | 2048 to 8192 |
| `openpgp_private_key` | `user_id` (required), `algorithm` (`ed25519`), `bits` (3072, RSA only), `capabilities` (`["sign", "encrypt"]`) | `user_id` non-empty, no control characters; `algorithm` `ed25519` or `rsa`; `bits` 2048 to 8192; `capabilities` a non-empty subset of `sign` and `encrypt`, none twice |
| `ssh_private_key` | `algorithm` (`ed25519`), `bits` (3072, RSA only), `comment` (none) | `algorithm` `ed25519` or `rsa`; `bits` 2048 to 8192; `comment` without control characters |
| `wireguard_private_key` | none | |
| `jwk_private_key` | `algorithm` (`ed25519`), `bits` (3072, RSA only), `kid` (none) | `algorithm` `ed25519`, `p256` or `rsa`; `bits` 2048 to 8192; `kid` non-empty, no control characters |
| `age_identity` | `hybrid` (`false`), safix only | |
| `x509_identity` | `san` (required), `usages` (`["server_auth"]`), `valid_for` (`30d`), `issuer` (`self_signed`), `algorithm` (`p256`) | `san` a non-empty list of `dns:<name>` or `ip:<address>`; `usages` a non-empty subset of `server_auth` and `client_auth`, none twice; `valid_for` whole days from `1d` to `200d`; `issuer` only `self_signed`; `algorithm` only `p256` |
| `dhparams` | `group` (`ffdhe4096`), `bits` (4096, `generated` only) | `group` one of `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` or `generated`; `bits` 2048 to 8192 |
| `pkcs12_keystore` | `key` (required), `certificate` (required), `chain` (none), `password` (required unless `empty_password`), `empty_password` (`false`), `friendly_name` (none) | the first four name entries, no two the same; `password` and `empty_password = true` exclude each other; `friendly_name` non-empty, no control characters |
| `reencoded_private_key` | `key` (required), `format` (required) | `key` names an entry; `format` `pkcs8`, `pkcs1` for an RSA key or `sec1` for an EC key |

Where secretspec leaves a bound open (`password.length`, `hex.bytes`, `base64.bytes`), safix sets the one in this table.
A declaration outside a bound is refused, never truncated.
An `ip:` subject alternative name is checked to parse and kept exactly as written.

### Roles

The entry a typed generator is declared on receives the primary value and is always encrypted.
Every other role reaches an entry only when a file of the generator names it with `output`.

| Type | Primary | Other roles |
| --- | --- | --- |
| `wireguard_private_key` | base64 private key | `public`: base64 public key |
| `age_identity` | `AGE-SECRET-KEY-1…` line | `recipient`: `age1…` line |
| `ssh_private_key` | OpenSSH private key | `public`: `authorized_keys` line with the comment |
| `rsa_private_key` | PKCS#1 PEM | `public`: SubjectPublicKeyInfo PEM |
| `jwk_private_key` | private JWK | `public`: the JWK without its private members, with `key_ops = ["verify"]` |
| `openpgp_private_key` | armored transferable secret key | `public`: armored certificate; `fingerprint`: upper-case hex |
| `x509_identity` | base64 of an empty-password PKCS#12 | `certificate`: PEM; `private_key`: PKCS#8 PEM, always encrypted |
| `dhparams` | PKCS#3 `DH PARAMETERS` PEM | none |
| `pkcs12_keystore` | the PKCS#12 file itself in a `binary` or `age` entry, one line of base64 of it in any other | none |
| `reencoded_private_key` | PEM: `PRIVATE KEY`, `RSA PRIVATE KEY` or `EC PRIVATE KEY` | none |

A tool's trailing newline is kept (PEM, armor, OpenSSH, the `authorized_keys` line); the single-line values safix composes carry none.
A public role is published only when its file says `secret = false`.

### Types that read other entries

`pkcs12_keystore` and `reencoded_private_key` derive their value from the entries their options name.
Those entries are the generator's dependencies: they order the run, carry a regeneration, and date `safix::check::derived_value_stale`.
`dependencies` itself stays refused on them.

An option names one of the person's own entries, an entry granted to them, or, in nix, another person's public output as `<owner>/<name>`.
In `safix.toml` it is the declaration key of a stored entry of the same profile.
Evaluation refuses an entry whose audience includes anyone who cannot read each source that is stored encrypted.

What a source holds is judged when the value is minted, and refused with `safix::generator_source_refused` naming the option and the entry:

- `key`: one unencrypted PEM private key, RSA, EC or Ed25519. An encrypted key, an OpenSSH key, a DSA key and any other algorithm are refused. `reencoded_private_key` also refuses an Ed25519 key, which has one form.
- `certificate`: one PEM certificate, of that key.
- `chain`: one or more PEM certificates, each the issuer of the one before it and the first the issuer of `certificate`, with no private key among them. Dates and trust are not judged.
- `password`: 1 to 1023 bytes of UTF-8 with no line break and no NUL.

A PKCS#12 file as any of the first three is refused with `safix::pkcs12_not_imported`.

A keystore is written with AES-256-CBC, PBKDF2 with HMAC-SHA-256 and 200,000 iterations, and an HMAC-SHA-256 integrity check of 200,000 iterations; .NET's default loader accepts up to 300,000 in one derivation.
Give a keystore Java opens a password of printable ASCII characters: Java 21 refuses any other for this encryption, though Java 25 accepts them.
Before a value is stored it is read back: the keystore is opened with its password and its key, certificate and chain are compared with the sources, and a re-encoded key's public half is compared with the source's.

### In `safix.toml`

`type = "<type>"` with `generate = true` or `generate = { … }` declares a typed generator on that entry.
Without `type`, use `generate.script` to declare a [script generator](../guides/generators.md#script-generators).
For typed generators the `generate` table holds the type's options beside fields safix reads itself:

- `files`: further outputs, each an entry of the same profile with its `output` role and its `secret` flag.
- `runtime_inputs`: on `command` only, command names with the built-in resolver and package names with the Nix resolver, `["coreutils"]` by default.
- `network`: on `command` only, whether it reaches the network, `false` by default.
- `tags`: words `safix generate --tag` selects the generator by.

Under a profile other than `default`, the entry and every `files` name are placed as `<entry>--<profile>`, and a `files` entry that profile does not declare is refused with `safix::declaration_invalid`.
A script can take `prompts`, `dependencies` and a `validation` fragment.
A value that is one typed answer needs none of them: it is the declaration's own [`prompt`](declaration-file.md#a-declaration).

### Differences from secretspec

- safix mints only at `safix generate` and `safix rotate`, never on resolution, because a mint is a commit.
- `command` runs inside the sandbox with no network unless declared and no read of the operator's home; secretspec runs it with `sh -c` and the user's full authority.
- Output that is empty or only whitespace from `command` is refused.
- `hybrid` on `age_identity`, and `runtime_inputs` and `network` on `command`, exist only in safix.
- `pkcs12_keystore` and `reencoded_private_key` exist only in safix, and are generators: their value is stored. secretspec's `pkcs12` derives an archive at delivery instead.
- Derived types (`pkcs12`, `pkcs8_private_key`, `x509_certificate`, `x509_certificate_chain`, `x509_issuer_chain`) and `credentials` are refused; roles cover the same need at mint time.
- An X.509 issuer other than `self_signed` is refused.

## A person

The person submodule is the value of `flake.safix.users.<name>`.
See [Custody](../concepts/custody.md).

#### `flake.safix.users.<name>.recipient`

*Type:* null or string. *Default:* `null`.

The age public key this person's secrets are encrypted to (a recipient, never an identity), and the field that gives them an anchor and a creation rule in the generated policy.

An X25519 recipient (`age1…`) or a hybrid post-quantum one (`age1pq1…`, from `safix keygen --kind age --hybrid`) is accepted.

#### `flake.safix.users.<name>.recipientNote`

*Type:* null or lines. *Default:* `null`.

Prose emitted above this person's key in the generated policy's keys block.

#### `flake.safix.users.<name>.recoveryRecipients`

*Type:* attribute set of recovery recipients. *Default:* `{ }`.

Further recipients belonging to this same person's custody, keyed by the anchor the generated policy defines them as, and added to every file their audience includes.

A hybrid post-quantum recipient (`age1pq1…`) is accepted here as it is for `recipient`.

#### `flake.safix.users.<name>.recoveryRecipients.<anchor>.key`

*Type:* string. *No default.*

The age public key, as it appears in the generated recipient policy.

#### `flake.safix.users.<name>.recoveryRecipients.<anchor>.note`

*Type:* null or lines. *Default:* `null`.

Prose emitted above this key in the generated policy's keys block.
It may span lines; this note, `recipientNote`, an organization's custody note and a recovery key's `note` are each refused where they hold a carriage return, another Unicode line break or a control character, because sops would read what follows it as policy.

#### `flake.safix.users.<name>.escrowedTo`

*Type:* list of strings. *Default:* `[ ]`.

The organizations this person consents to the escrow of; every file their audience covers gains those organizations' custody keys at the next re-wrap.

#### `flake.safix.users.<name>.managedBy`

*Type:* null or string. *Default:* `null`.

The organization whose managers scaffold for this person, which hands out no read of anything.

#### `flake.safix.users.<name>.carries`

*Type:* attribute set of overrides. *Default:* `{ }`.

The catalogue entries this person carries on every host, each optionally adjusted by an override.

#### `flake.safix.users.<name>.private`

*Type:* attribute set of entries. *Default:* `{ }`.

Secrets belonging to this person alone, declared here rather than in the catalogue; declaring one is itself selecting it.

#### `flake.safix.users.<name>.sharedWith`

*Type:* attribute set of attribute sets of grants. *Default:* `{ }`.

Outbound sharing declared by the owner: `<subject>.<name>` makes this person's `<name>` resolve into that subject's secret set as well.

#### `flake.safix.users.<name>.sharedWith.<subject>.<name>`

*Type:* a submodule with no fields. *No default.*

The grant itself, which carries no fields: it is the owner's statement that a name they hold is to reach one other subject.

#### `flake.safix.users.<name>.perHost`

*Type:* attribute set of scopes, keyed by hostname. *Default:* `{ }`.

Per-hostname adjustments to the union of `carries`, `private` and the secrets shared to this person.

#### `flake.safix.users.<name>.perTag`

*Type:* attribute set of scopes, keyed by tag. *Default:* `{ }`.

Per-tag adjustments to the union of `carries`, `private` and the secrets shared to this person.

## A scope, and an override

A scope is the value of one `perHost.<host>` or `perTag.<tag>` key.
An override is a partial entry: each field is nullable with a null default, and only the non-null ones apply.
The paths below name the `perHost` form; `perTag` takes the same submodule, as does `carries.<name>`.

#### `flake.safix.users.<name>.perHost.<host>.add`

*Type:* attribute set of overrides. *Default:* `{ }`.

The secrets carried in this scope.

#### `flake.safix.users.<name>.perHost.<host>.omit`

*Type:* attribute set of overrides. *Default:* `{ }`.

The secrets dropped in this scope; only the keys are used.

#### `flake.safix.users.<name>.perHost.<host>.force`

*Type:* attribute set of overrides. *Default:* `{ }`.

The secrets re-added after `omit`, beating it within the same resolution.

#### `flake.safix.users.<name>.carries.<name>.mode`

*Type:* null or string. *Default:* `null`.

Overrides the on-disk mode in this scope; `null` leaves the entry's mode standing.

#### `flake.safix.users.<name>.carries.<name>.path`

*Type:* null or a function to a string. *Default:* `null`.

Overrides the on-disk path in this scope, as a function of the configuration materializing it; `null` leaves the entry's path standing.

#### `flake.safix.users.<name>.carries.<name>.rotation`

*Type:* null or string. *Default:* `null`.

Overrides the rotation policy in this scope; `null` leaves the entry's policy standing.

## A machine

#### `flake.safix.machines.<name>.recipient`

*Type:* null or string. *Default:* `null`.

The age public key this machine's system scope already decrypts with, the `ssh-to-age` form of the host's ed25519 key, so declaring a machine mints no second identity.
A host with only an RSA host key declares its `ssh-rsa` line, of 2048 bits or more, and derives from it with `safix.identity.deriveHostKeyTypes`; see [RSA host keys](../guides/migrating-from-sops-nix-and-agenix.md#rsa-host-keys).

#### `flake.safix.machines.<name>.deployTo`

*Type:* null or string. *Default:* `null`.

The SSH host or `user@host` for [deploy](cli/hosts.md#deploy).
Leave it unset to exclude the machine from automatic deployments.

#### `flake.safix.machines.<name>.pending`

*Type:* boolean. *Default:* `false`.

Whether the machine is declared before its recipient is known, for a host that mints its identity at its first boot; accepted only while `recipient` is null.
A grant to it is then accepted: files are encrypted to the rest of their audience, its configuration evaluates and builds, its installer refuses with `safix::machine_pending`, and `safix check` fails until it is enrolled.
An entry with `neededFor = "users"` or `"initrd"` is refused at evaluation on it.
See [Bringing up a new host](../guides/unattended-hosts.md#bringing-up-a-new-host).

#### `flake.safix.machines.<name>.recipientNote`

*Type:* null or lines. *Default:* `null`.

Prose emitted above this machine's key in the generated policy's keys block, where the key earns an anchor at all.

#### `flake.safix.machines.<name>.owner`

*Type:* null or string. *Default:* `null`.

The person or organization this machine belongs to: a record that confers no powers, and what gives an `ownerOf.<machine>` grant somewhere to resolve through.

#### `flake.safix.machines.<name>.tags`

*Type:* list of strings. *Default:* `[ ]`.

The tags this machine carries, against which a person's `perTag` adds, omits and forces entries.

## Machine installation

These settings belong to the declaration, whether the target runs Nix or not.
In [`safix.toml`](declaration-file.md#machine-settings) use snake case for each option and log class.
A Nix profile selecting this machine takes these settings as defaults; its local options win.
A [bundle](cli/hosts.md#bundle) uses the declaration alone, never the configuration of a NixOS, nix-darwin or System Manager host.
Choose one installer per system: running both would give two writers control of the same store, destinations and service actions.

#### `flake.safix.machines.<name>.identity`

*Type:* set of optional fields. *Default:* all `null`.

- `keyFile` names the age identity file and `gnupgHome` the OpenPGP keyring directory.
- `sshKeyPaths` lists SSH identity files; `null` uses platform defaults, while `[ ]` disables them.
- `sshKeyCommand` is an argument list starting with an absolute program path.
  Its arguments are public.

Use absolute paths on the target, outside the Nix store, and never include private keys.

#### `flake.safix.machines.<name>.installer`

*Type:* set of optional fields. *Default:* all `null`.

- `keepGenerations` keeps one generation by default; zero keeps all.
- `log` lists `"keyImport"` and/or `"secretChanges"`; the default is an empty list.
- `useTmpfs` requests tmpfs with swap disabled instead of ramfs on Linux.
- `acceptHibernation` acknowledges exposure of installed values on the resume device.
- `acceptUnencryptedIdentity` acknowledges exposure of the early boot identity in the initrd.
- `initrdIdentity` names an existing subject with a separate age recipient dedicated to this machine's early entries.
  It does not grant access; grant the subject each early entry explicitly.

The three switches default to false for bundles.
Leave unsupported settings unset, including Linux boot settings on macOS.

#### `flake.safix.machines.<name>.templates`

*Type:* attribute set of templates. *Default:* `{ }`.

Each template needs public `content`, with `<safix:token>` for a secret named `token`.
The target substitutes values in memory.

#### `flake.safix.machines.<name>.convertedSecrets`

*Type:* attribute set of conversions. *Default:* `{ }`.

Set `from` to the name of an installed secret, not another conversion.
Set `type` to `"x509_certificate"`, `"x509_certificate_chain"`, `"x509_issuer_chain"` or `"pkcs8_private_key"`.
The default `format` is `"pem"`; `"der"` is for single certificates or keys only.
A conversion takes its own `neededFor` (default `"services"`) and `acceptUnencryptedBoot` (default `false`).

Both templates and conversions accept these destination options:

| Option | Default | Meaning |
| --- | --- | --- |
| `path` | `null` | Absolute path, otherwise the output name under the target store |
| `delivery` | `"link"` | Symbolic link or `"copy"` for a program requiring a regular file |
| `mode` | `"0400"` | Three or four octal digits |
| `owner`, `group` | `null` | Account and group on the target |
| `uid`, `gid` | `0` | Numeric IDs used when the names are unset |
| `restartUnits`, `reloadUnits` | `[ ]` | Units to restart or reload when the result changes |

## A service

#### `flake.safix.services.<name>.machines`

*Type:* list of strings. *Default:* `[ ]`.

The machines this service runs on, whose recipients an audience naming the service is encrypted to.

#### `flake.safix.services.<name>.owner`

*Type:* null or string. *Default:* `null`.

The person or organization this service belongs to, on the same terms as a machine's owner: it confers no powers.

#### `flake.safix.services.<name>.user`

*Type:* null or string. *Default:* `null`.

The unix account this service's landed entries belong to, or `null` to leave them to the provisioner; refused at user scope, which has no ownership axis.

#### `flake.safix.services.<name>.group`

*Type:* null or string. *Default:* `null`.

The unix group this service's landed entries belong to, refused at user scope on the same ground as `user`.

## A group, a silo set, and an organization

#### `flake.safix.groups.<name>.members`

*Type:* list of strings. *Default:* `[ ]`.

The subjects this group consists of: people, machines, services, or other groups; an organization is refused here.

#### `flake.safix.silos.<name>.groups`

*Type:* list of strings. *Default:* `[ ]`.

The groups this set holds mutually exclusive, so that evaluation refuses any file whose audience would reach subjects of two of them.

#### `flake.safix.organizations.<name>.custody`

*Type:* attribute set of recovery recipients. *Default:* `{ }`.

The escrow identities this organization holds, keyed by the anchor the generated policy defines each as; rotating one here re-wraps every consenting person's files at the next `safix fix`.
Each takes the same two fields as a person's recovery recipient: `key`, the age public key, and `note`, prose written above it in the policy; see [`recoveryRecipients`](#flakesafixusersnamerecoveryrecipients).
An empty `custody` that an escrow declaration, a grant or an owned machine or service reaches is refused at evaluation, because a file would be encrypted to nobody.

#### `flake.safix.organizations.<name>.managers`

*Type:* list of strings. *Default:* `[ ]`.

The people who scaffold for this organization, which places no key in any audience and adds no recipient to any file.

## Naming a mapping

A mapping's name is the identifier `safix sync` and `safix audit` narrow a run by, and belongs to neither side.
It may not be a word those subcommands read as a target, so evaluation refuses these on every target: `clan`, `keepassxc`, `pass`, `bitwarden`, `1password`, `all`, `secret-service`, `lastpass`, `protonpass`, `dashlane`, `bws`, `passbolt`, `keeper`, `sops-file`, `age-dotenv`, `gopass`, `passage`, `ejson`, `kubernetes`, `macos-keychain`, `setec`, `openbao`, `hashicorp-vault`, `aws-secrets-manager`, `aws-parameter-store`, `google-secret-manager`, `azure-key-vault`, `scaleway-secret-manager`, `doppler`, `infisical`, `fly`, `cloudflare`, `cloudflare-worker`, `vercel`, `gitlab` and `heroku`.
`all` names no target: it is reserved so that a mapping of that name is not mistaken for every mapping.

## The safix side of a mapping

Every sync target's mapping carries the same two-field `safix` side, so it is documented once here.
The paths below name the clan target's form; the other targets take the identical submodule under their own `mappings`.

#### `flake.safix.bridge.mappings.<name>.safix`

*Type:* a submodule. *No default.*

The safix half: a person, and a name that person holds.

#### `flake.safix.bridge.mappings.<name>.safix.user`

*Type:* string. *No default.*

The person that holds the value.

#### `flake.safix.bridge.mappings.<name>.safix.name`

*Type:* string. *No default.*

The secret that person holds, as they hold it.

## What a mapped entry carries beside its value

The field submodule is shared by every store target: it is the value of `kdbx.fields` on KeePassXC and of `<target>.fields` on every other.
A clan mapping has none.
Each scalar takes a literal string or `{ entry = "<name>"; }`, which sources the field from another entry of the mapping's own person, decrypted when the mapping is converged and never at evaluation.
A target that cannot carry a field refuses the declaration at evaluation rather than writing less than it says.

#### `fields.username`

*Type:* null, a string, or an entry reference. *Default:* `null`.

The username to set on the far side's entry; `null` leaves the field alone.

#### `fields.url`

*Type:* null, a string, or an entry reference. *Default:* `null`.

The address the entry's credential is used at; `null` leaves the field alone.

#### `fields.notes`

*Type:* null, a string, or an entry reference. *Default:* `null`.

The entry's note, as free text; `null` leaves the field alone.

#### `fields.tags`

*Type:* list of strings or entry references. *Default:* `[ ]`.

The tags to set on the far side's entry; an empty list leaves them alone, and a target that cannot carry tags refuses a non-empty list.

#### `fields.<field>.entry`

*Type:* string. *No default.*

Another entry of this mapping's own person, whose value becomes this field.

## The clan bridge

#### `flake.safix.bridge.clanFlake`

*Type:* null or path. *Default:* `null`.

The clan this consumer bridges to, as a flake reference, declared once for the consumer; a second declaration is refused rather than resolved by taking the first.

#### `flake.safix.bridge.mappings`

*Type:* attribute set of clan mappings. *Default:* `{ }`.

Every standing relationship between a clan var and a safix entry, keyed by the mapping's own identifier.

#### `flake.safix.bridge.mappings.<name>.direction`

*Type:* one of `"clan-to-safix"`, `"safix-to-clan"`, `"two-way"`. *No default.*

Which way the value moves, written as its endpoints rather than as a verb either tool speaks.

#### `flake.safix.bridge.mappings.<name>.clan`

*Type:* a submodule. *No default.*

The clan half, none of which evaluation verifies: a clan side that does not resolve is refused when a transfer reaches the mapping.

#### `flake.safix.bridge.mappings.<name>.clan.placement`

*Type:* one of `"shared"`, `"per-machine"`. *Default:* `"per-machine"`.

Which of clan's own placements the var is declared under.

#### `flake.safix.bridge.mappings.<name>.clan.machine`

*Type:* null or string. *Default:* `null`.

The clan machine the var belongs to: required under `per-machine`, and refused under `shared`, where the answering machine is discovered at run time.

#### `flake.safix.bridge.mappings.<name>.clan.generator`

*Type:* string. *No default.*

The clan generator that declares the var.

#### `flake.safix.bridge.mappings.<name>.clan.file`

*Type:* string. *No default.*

The file that generator declares, named as clan names it.

## KeePassXC

#### `flake.safix.keepassxc.database`

*Type:* null or string. *Default:* `null`.

The password database `safix sync` converges against, as an absolute path on the machine the verb runs on and a string rather than a nix path, which would be copied into the world-readable store.

#### `flake.safix.keepassxc.keyFile`

*Type:* null or string. *Default:* `null`.

A key file the database's own composite key requires to open, as an absolute path and for the same reason a string rather than a nix path.

#### `flake.safix.keepassxc.yubikey`

*Type:* null or a submodule. *Default:* `null`.

A YubiKey challenge-response slot the database's own composite key requires, or `null` when the database opens on its password alone; nothing here programs, reprograms or deletes a slot.

#### `flake.safix.keepassxc.yubikey.slot`

*Type:* string. *No default.*

The challenge-response slot the composite key reads, as `keepassxc-cli`'s `-y` flag takes it.

#### `flake.safix.keepassxc.yubikey.serial`

*Type:* null or string. *Default:* `null`.

The card's serial number, disambiguating which connected YubiKey answers the challenge, or `null` to accept whichever one does.

#### `flake.safix.keepassxc.group`

*Type:* string. *Default:* `"safix"`.

The group every mapped entry's path is relative to; `safix sync` creates it and the groups under it where they are absent, and removes none of them.

#### `flake.safix.keepassxc.mappings`

*Type:* attribute set of database mappings. *Default:* `{ }`.

Every standing relationship between a safix entry and an entry in the database, keyed by the mapping's own identifier.

#### `flake.safix.keepassxc.mappings.<name>.mode`

*Type:* one of `"safix-to-keepassxc"`, `"keepassxc-to-safix"`, `"two-way"`, `"backup"`. *No default.*

Which way this mapping converges, declared here rather than passed at the invocation.

#### `flake.safix.keepassxc.mappings.<name>.kdbx`

*Type:* a submodule. *No default.*

The database half, which evaluation does not verify: the group and the entry are content of an encrypted file.

#### `flake.safix.keepassxc.mappings.<name>.kdbx.path`

*Type:* string. *No default.*

Where the entry sits under the declared group; the last segment becomes the entry's title and the leading segments are groups.

#### `flake.safix.keepassxc.mappings.<name>.kdbx.fields`

*Type:* the field submodule. *Default:* `{ }`.

What the entry carries beside its value; `tags` and an entry-sourced field are both refused for this target, whose only channel for a field is an argument vector.

## pass

#### `flake.safix.pass.store`

*Type:* string. *Default:* `"~/.password-store"`.

The `pass` store `safix sync` converges against; a leading `~` is expanded by the runtime rather than by nix, because evaluation has no home to expand against.

#### `flake.safix.pass.mappings`

*Type:* attribute set of store mappings. *Default:* `{ }`.

Every standing relationship between a safix entry and an entry in the `pass` store, keyed by the mapping's own identifier.

#### `flake.safix.pass.mappings.<name>.mode`

*Type:* one of `"safix-to-pass"`, `"pass-to-safix"`, `"two-way"`, `"backup"`. *No default.*

Which way this mapping converges.

#### `flake.safix.pass.mappings.<name>.pass`

*Type:* a submodule. *No default.*

The store half, which evaluation does not verify: the entry is one gpg-encrypted file.

#### `flake.safix.pass.mappings.<name>.pass.path`

*Type:* string. *No default.*

The entry path inside the declared store, as `pass` itself spells one: no leading slash and no `.gpg` suffix.

#### `flake.safix.pass.mappings.<name>.pass.fields`

*Type:* the field submodule. *Default:* `{ }`.

What the record carries beside its value; this target carries every field, because the whole body crosses on standard input.

## Bitwarden

#### `flake.safix.bitwarden.server`

*Type:* null or string. *Default:* `null`.

The vault server every mapping here is converged against, or `null` for whichever server the operator's own client is configured against; a declared URL that is not the one reached is refused before any side is read.

#### `flake.safix.bitwarden.mappings`

*Type:* attribute set of vault mappings. *Default:* `{ }`.

Every standing relationship between a safix entry and an item in the vault, keyed by the mapping's own identifier.

#### `flake.safix.bitwarden.mappings.<name>.mode`

*Type:* one of `"safix-to-bitwarden"`, `"bitwarden-to-safix"`, `"two-way"`, `"backup"`. *No default.*

Which way this mapping converges.

#### `flake.safix.bitwarden.mappings.<name>.bitwarden`

*Type:* a submodule. *No default.*

The vault half, none of which evaluation verifies: the folder and the item are content of a vault behind a network service.

#### `flake.safix.bitwarden.mappings.<name>.bitwarden.folder`

*Type:* null or string. *Default:* `null`.

The vault folder the item sits in, or `null` for the vault's root, which is where an item in no folder lives.

#### `flake.safix.bitwarden.mappings.<name>.bitwarden.item`

*Type:* string. *No default.*

The item's name as the person holding it sees it, never the vault's own identifier.

#### `flake.safix.bitwarden.mappings.<name>.bitwarden.fields`

*Type:* the field submodule. *Default:* `{ }`.

What the item carries beside its value; `tags` is refused for this target, which has no tag concept.

## 1Password

#### `flake.safix.onepassword.account`

*Type:* null or string. *Default:* `null`.

The account shorthand, sign-in address or user id every invocation names, or `null` to let the program resolve its own; safix signs nothing in and holds no session.

#### `flake.safix.onepassword.mappings`

*Type:* attribute set of vault mappings. *Default:* `{ }`.

Every standing relationship between a safix entry and an item in a 1Password vault, keyed by the mapping's own identifier.

#### `flake.safix.onepassword.mappings.<name>.mode`

*Type:* one of `"safix-to-1password"`, `"1password-to-safix"`, `"two-way"`, `"backup"`. *No default.*

Which way this mapping converges.

#### `flake.safix.onepassword.mappings.<name>.onepassword`

*Type:* a submodule. *No default.*

The 1Password half, which evaluation verifies neither side of, because both are content of a remote service.

#### `flake.safix.onepassword.mappings.<name>.onepassword.vault`

*Type:* string. *No default.*

The vault the mapped item lives in, by name; there is no default, because a service account cannot reach a built-in vault at all.

#### `flake.safix.onepassword.mappings.<name>.onepassword.item`

*Type:* string. *No default.*

The item's title inside that vault.

#### `flake.safix.onepassword.mappings.<name>.onepassword.replacesPasskey`

*Type:* boolean. *Default:* `false`.

Allow a JSON edit of a Login without the `safix-created` marker, even though it may remove a passkey.
Use a dedicated Login without a passkey instead.

#### `flake.safix.onepassword.mappings.<name>.onepassword.fields`

*Type:* the field submodule. *Default:* `{ }`.

What the item carries beside its value; every field is carried, and a declared url becomes the item's own autofill website.

## The other store targets

Each target below is declared under `flake.safix.<target>`, and all of them share the shape in this section; the sections after it list what each adds.
`<target>` stands for the option in the first column and `<word>` for the word beside it, which `safix sync` and `safix audit` name the target by.

#### `flake.safix.<target>.mappings`

*Type:* attribute set of mappings. *Default:* `{ }`.

Every standing relationship between a safix entry and an address in that store, keyed by the mapping's own identifier.

#### `flake.safix.<target>.mappings.<name>.mode`

*Type:* one of `"safix-to-<word>"`, `"<word>-to-safix"`, `"two-way"`, `"backup"`. *No default.*

Which way this mapping converges.
The option's type admits all four on every target, and a mode the table leaves out is refused at evaluation with the reason.

#### `flake.safix.<target>.mappings.<name>.safix`

*Type:* a submodule. *No default.*

The safix half: [the two fields](#the-safix-side-of-a-mapping) every mapping has.

#### `flake.safix.<target>.mappings.<name>.<target>`

*Type:* a submodule. *No default.*

The store half: the options that name one address in the store, listed in the target's own section, and `fields`.
Evaluation judges its shape and never whether the store holds anything there.

#### `flake.safix.<target>.mappings.<name>.<target>.fields`

*Type:* [the field submodule](#what-a-mapped-entry-carries-beside-its-value). *Default:* `{ }`.

What the item carries beside its value; declaring a field the table does not list is refused at evaluation.
A target whose one mode reads the store has its fields compared and never written.

| `<target>` | `<word>` | Modes accepted | Fields carried | Reserved for a two-way mapping's memory |
| --- | --- | --- | --- | --- |
| `secretService` | `secret-service` | all four | none | the attribute `safix-sync-state` |
| `lastpass` | `lastpass` | all four | `username`, `url`, `notes` | a `name` ending in `.safix-sync-state` |
| `protonpass` | `protonpass` | all but `two-way` | `username`, `url` | nothing |
| `dashlane` | `dashlane` | `dashlane-to-safix` | `username`, `url`, `notes` | nothing |
| `bws` | `bws` | `bws-to-safix` | `notes` | nothing |
| `passbolt` | `passbolt` | `passbolt-to-safix` | `username`, `url`, `notes` | nothing |
| `keeper` | `keeper` | `keeper-to-safix` | `username`, `url`, `notes` | nothing |
| `sopsFile` | `sops-file` | all four | none | a `key` that begins with the part `safix-sync-state`, or whose last part begins with `SAFIX_SYNC_STATE_` or ends in `.safix-sync-state` |
| `ageDotenv` | `age-dotenv` | all four; the three that write need [`allRecipientsAfterWrite`](#flakesafixagedotenvfilesnameallrecipientsafterwrite) | none | nothing |
| `gopass` | `gopass` | all four | all four | a `path` ending in `.safix-sync-state` |
| `passage` | `passage` | all four | all four | a `path` ending in `.safix-sync-state` |
| `ejson` | `ejson` | `ejson-to-safix` | none | nothing |
| `kubernetes` | `kubernetes` | all four | none | a `secret` ending in `.safix-sync-state` |
| `macosKeychain` | `macos-keychain` | all four | none | a `service` ending in `.safix-sync-state` |
| `setec` | `setec` | all four | none | a `name` ending in `.safix-sync-state` |
| `openbao` | `openbao` | all four | none | a `name` ending in `.safix-sync-state` |
| `hashicorpVault` | `hashicorp-vault` | all four | none | a `name` ending in `.safix-sync-state` |
| `awsSecretsManager` | `aws-secrets-manager` | all four | none | a `name` ending in `.safix-sync-state` |
| `awsParameterStore` | `aws-parameter-store` | all four | none | a `name` ending in `.safix-sync-state` |
| `googleSecretManager` | `google-secret-manager` | all four | none | a `name` ending in `-safix-sync-state`, in any case |
| `azureKeyVault` | `azure-key-vault` | all four | none | a `name` ending in `-safix-sync-state`, in any case |
| `scalewaySecretManager` | `scaleway-secret-manager` | all four | none | a `name` ending in `-safix-sync-state`, in any case |
| `doppler` | `doppler` | all four | none | a `name` ending in `_SAFIX_SYNC_STATE` |
| `infisical` | `infisical` | all four | none | a `name` ending in `_SAFIX_SYNC_STATE` |
| `fly` | `fly` | `backup` | none | nothing |
| `cloudflare` | `cloudflare` | `backup` | none | nothing |
| `cloudflareWorker` | `cloudflare-worker` | `backup` | none | nothing |
| `vercel` | `vercel` | `backup` | none | nothing |
| `gitlab` | `gitlab` | `backup`, `gitlab-to-safix` | none | nothing |
| `heroku` | `heroku` | all four | none | a `name` ending in `_SAFIX_SYNC_STATE` |

What each command does with a mapping is in [Commands: password managers and the clan bridge](cli/password-managers.md), and a worked declaration of each target is in the guide its section names.

## The Secret Service

The guide is [Syncing with the desktop keyring](../guides/secret-service.md).

#### `flake.safix.secretService.mappings.<name>.secretService.attributes`

*Type:* attribute set of strings. *No default.*

The attributes naming one item, as `secret-tool store` takes them; an empty set is refused.
The Secret Service matches every item whose attributes include these, and any program on the session bus reads them without unlocking, so they are names and never secrets.

#### `flake.safix.secretService.mappings.<name>.secretService.label`

*Type:* null or string. *Default:* `null`.

The label an item written by safix carries, as the keyring's own window shows it, or `null` for the address.

## LastPass

The guide is [Syncing with LastPass](../guides/lastpass.md).

#### `flake.safix.lastpass.mappings.<name>.lastpass.name`

*Type:* string. *No default.*

The account's full name, `<folder>/<name>`, or a bare name for an account outside every folder.
An empty name, one ending with `/` and one made of digits alone, which `lpass` reads as an account id, are refused.

## Proton Pass

The guide is [Syncing with Proton Pass](../guides/proton-pass.md).

#### `flake.safix.protonpass.mappings.<name>.protonpass.vault`

*Type:* string. *No default.*

The name of the vault holding the item; an empty name, or one containing `/`, is refused.

#### `flake.safix.protonpass.mappings.<name>.protonpass.title`

*Type:* string. *No default.*

The item's title, which may not be empty.

## Dashlane

The guide is [Reading from Dashlane](../guides/dashlane.md).

#### `flake.safix.dashlane.mappings.<name>.dashlane.title`

*Type:* string. *No default.*

The credential's title, matched exactly; it may not be empty.

## Bitwarden Secrets Manager

The guide is [Reading from Bitwarden Secrets Manager](../guides/bitwarden-secrets-manager.md).

#### `flake.safix.bws.mappings.<name>.bws.project`

*Type:* string. *No default.*

The UUID of the project holding the secret, as `bws project list` prints it; anything else is refused.

#### `flake.safix.bws.mappings.<name>.bws.key`

*Type:* string. *No default.*

The secret's key, matched exactly; it may not be empty.

## Passbolt

The guide is [Reading from Passbolt](../guides/passbolt.md).

#### `flake.safix.passbolt.mappings.<name>.passbolt.id`

*Type:* string. *No default.*

The resource's UUID, the one thing the client reads a resource by; anything else is refused.

## Keeper

The guide is [Reading from Keeper](../guides/keeper.md).

#### `flake.safix.keeper.mappings.<name>.keeper.uid`

*Type:* string. *No default.*

The record's UID: 22 letters, digits, `-` and `_`; anything else, a title included, is refused.

## SOPS files safix does not govern

The guide is [Syncing with a SOPS file safix does not govern](../guides/sops-files.md).

#### `flake.safix.sopsFile.mappings.<name>.sopsFile.file`

*Type:* string. *No default.*

The SOPS file: an absolute path, a path under `~/`, or one relative to the repository root, and a string rather than a nix path, which would name a copy in the store.
A file in the nix store, and one under safix's own [storage roots](#storage-roots), are refused.

#### `flake.safix.sopsFile.mappings.<name>.sopsFile.key`

*Type:* string. *No default.*

The path to one value inside the file, its parts separated by `/` and a list item named by its number.
An empty part is refused, and so is a path beginning with `sops`, which is the file's own metadata.

#### `flake.safix.sopsFile.mappings.<name>.sopsFile.format`

*Type:* null or one of `"yaml"`, `"json"`, `"dotenv"`, `"ini"`. *Default:* `null`.

The file's SOPS format, or `null` to read it off the file's extension.

## Age-encrypted dotenv files

The guide is [Syncing with an age-encrypted dotenv file](../guides/age-dotenv.md).

#### `flake.safix.ageDotenv.files`

*Type:* attribute set of files. *Default:* `{ }`.

Each encrypted dotenv file mappings name, by a name of your own; two names for one path are refused.

#### `flake.safix.ageDotenv.files.<name>.path`

*Type:* string. *No default.*

The encrypted file: an absolute path, a path under `~/`, or one relative to the repository root, and a string rather than a nix path.

#### `flake.safix.ageDotenv.files.<name>.allRecipientsAfterWrite`

*Type:* list of strings. *Default:* `[ ]`.

Every recipient the file has after safix writes it, as age recipients and SSH public keys, your own among them.
The list is complete and not an addition: a write encrypts the whole file again to exactly these, and anyone who could open it before and is not listed loses access.
Empty means the file is only read, and a mapping that writes it is refused; a list mixing post-quantum (`age1pq1`, `age1tagpq1`) and classic recipients is refused as well, because age encrypts no file to both.

#### `flake.safix.ageDotenv.mappings.<name>.ageDotenv.file`

*Type:* string. *No default.*

The file, by the name `flake.safix.ageDotenv.files` declares it under.

#### `flake.safix.ageDotenv.mappings.<name>.ageDotenv.key`

*Type:* string. *No default.*

The key the file assigns the value to, which matches `[A-Za-z_][A-Za-z0-9_]*`.

## gopass and passage

The guide is [Syncing with gopass and passage](../guides/gopass-and-passage.md).
gopass has no setting of its own: which stores there are and where they are mounted is its own configuration.

#### `flake.safix.passage.store`

*Type:* string. *Default:* `"~/.passage/store"`.

The passage store's directory, an absolute path or one under `~/`, which safix names to `passage` as `PASSAGE_DIR` whatever the environment holds.

#### `flake.safix.gopass.mappings.<name>.gopass.path`, `flake.safix.passage.mappings.<name>.passage.path`

*Type:* string. *No default.*

The entry's path, as `gopass show` or `passage show` takes it; a gopass path may begin with a mounted store's name.
An empty path, one beginning with `-` or `/` or ending with `/`, and one with an empty part, `.` or `..` in it are refused.

## EJSON files

The guide is [Reading an EJSON file](../guides/ejson.md).

#### `flake.safix.ejson.keydir`

*Type:* null or string. *Default:* `null`.

The directory `ejson` finds private keys in: an absolute path, a path under `~/`, or one relative to the repository root.
`null` leaves it to `ejson`, which reads `EJSON_KEYDIR` and then `/opt/ejson/keys`.

#### `flake.safix.ejson.mappings.<name>.ejson.file`

*Type:* string. *No default.*

The EJSON file, spelled as `keydir` is, and a string rather than a nix path.

#### `flake.safix.ejson.mappings.<name>.ejson.key`

*Type:* string. *No default.*

The path to one value inside the file, its parts separated by `/` and a list item named by its number.
A path with an empty part is refused, and so is one whose last part begins with `_`, which `ejson` leaves readable.

## Kubernetes Secrets

The guide is [Syncing with a Kubernetes Secret](../guides/kubernetes.md).

#### `flake.safix.kubernetes.context`

*Type:* null or string. *Default:* `null`.

The kubeconfig context every mapping reaches.
It is required once a mapping is declared, because `kubectl`'s current context changes with whatever was last run.

#### `flake.safix.kubernetes.mappings.<name>.kubernetes.namespace`

*Type:* string. *No default.*

The namespace the Secret is in, which has to exist already.

#### `flake.safix.kubernetes.mappings.<name>.kubernetes.secret`

*Type:* string. *No default.*

The Secret's name; one that is not there is created with the type `Opaque`.
A name or namespace Kubernetes would not accept is refused.

#### `flake.safix.kubernetes.mappings.<name>.kubernetes.key`

*Type:* string. *No default.*

The key inside the Secret that holds the value: letters, digits, `-`, `_` and `.`, and neither `.` alone nor beginning with `..`.

## The macOS keychain

The guide is [Syncing with the macOS keychain](../guides/macos-keychain.md).

#### `flake.safix.macosKeychain.keychain`

*Type:* string. *Default:* `"~/Library/Keychains/login.keychain-db"`.

The one keychain file every mapping reaches, an absolute path or one under `~/`, rather than the search list `security` would otherwise answer from.

#### `flake.safix.macosKeychain.mappings.<name>.macosKeychain.service`

*Type:* string. *No default.*

The item's service, which Keychain Access calls Where.
An empty string or a line break is refused in it, in `account` and in `label`.

#### `flake.safix.macosKeychain.mappings.<name>.macosKeychain.account`

*Type:* string. *No default.*

The item's account.

#### `flake.safix.macosKeychain.mappings.<name>.macosKeychain.label`

*Type:* null or string. *Default:* `null`.

The item's label, which Keychain Access calls Name, or `null` for the service.
An item already there under another label has to be declared with it, because `security` finds the item to update by its label too.

## setec

The guide is [Syncing with setec](../guides/setec.md).

#### `flake.safix.setec.server`

*Type:* null or string. *Default:* `null`.

The server's URL, required once a mapping is declared and refused unless it begins with `https://`; `SETEC_SERVER` is not read.

#### `flake.safix.setec.mappings.<name>.setec.name`

*Type:* string. *No default.*

The secret's name on the server, which may be neither empty nor begin with `-`.

## OpenBao and HashiCorp Vault

The guide is [Syncing to secret servers and cloud secret stores](../guides/secret-servers.md).
The two targets take the same options.

#### `flake.safix.openbao.address`, `flake.safix.hashicorpVault.address`

*Type:* null or string. *Default:* `null`.

The server's address, passed to `bao` or `vault` as `-address`; `null` leaves it to the client's own environment and configuration.

#### `flake.safix.openbao.namespace`, `flake.safix.hashicorpVault.namespace`

*Type:* null or string. *Default:* `null`.

The namespace on the server, passed as `-namespace`, or `null` for none.

#### `flake.safix.openbao.mount`, `flake.safix.hashicorpVault.mount`

*Type:* string. *Default:* `"secret"`.

The KV version 2 engine's mount point.

#### `flake.safix.openbao.prefix`, `flake.safix.hashicorpVault.prefix`

*Type:* null or string. *Default:* `null`.

The path under which a report lists secrets no mapping declares, or `null` to list nothing.

#### `flake.safix.openbao.mappings.<name>.openbao.name`, `flake.safix.hashicorpVault.mappings.<name>.hashicorpVault.name`

*Type:* string. *No default.*

The secret's path inside the mount.
An empty path, one beginning with `-` or `/` or ending with `/`, and one holding `//` or `#` are refused.

#### `flake.safix.openbao.mappings.<name>.openbao.key`, `flake.safix.hashicorpVault.mappings.<name>.hashicorpVault.key`

*Type:* string. *Default:* `"value"`.

The key inside the secret that holds the value; a write changes this key and keeps the others.
An empty key, one beginning with `-`, and one holding `#` or `=` are refused.

## AWS Secrets Manager and Parameter Store

The guide is [Syncing to secret servers and cloud secret stores](../guides/secret-servers.md#aws-secrets-manager-and-parameter-store).
The two targets take the same options and refuse different names.

#### `flake.safix.awsSecretsManager.region`, `flake.safix.awsParameterStore.region`

*Type:* null or string. *Default:* `null`.

The region, passed as `--region`, or `null` for the CLI's own configuration.

#### `flake.safix.awsSecretsManager.profile`, `flake.safix.awsParameterStore.profile`

*Type:* null or string. *Default:* `null`.

The CLI profile, passed as `--profile`, or `null` for the CLI's own credential chain.

#### `flake.safix.awsSecretsManager.endpoint`, `flake.safix.awsParameterStore.endpoint`

*Type:* null or string. *Default:* `null`.

An endpoint replacing the service's own, passed as `--endpoint-url`, such as a local emulator; `null` for the service itself.

#### `flake.safix.awsSecretsManager.prefix`, `flake.safix.awsParameterStore.prefix`

*Type:* null or string. *Default:* `null`.

The name prefix under which a report lists secrets no mapping declares, or `null` to list nothing.

#### `flake.safix.awsSecretsManager.mappings.<name>.awsSecretsManager.name`

*Type:* string. *No default.*

The secret's name: 1 to 512 letters, digits and `/_+=.@-`.
A name beginning with `-`, an ARN, and a name ending in a hyphen and six letters or digits, which the service reads as the random suffix of an ARN, are refused.

#### `flake.safix.awsParameterStore.mappings.<name>.awsParameterStore.name`

*Type:* string. *No default.*

The parameter's name: 1 to 1011 letters, digits and `/_.-`, beginning with `/` where it holds one.
A name beginning with `-`, or with `aws` or `ssm` in any case after an optional `/`, is refused.

## Google Secret Manager

The guide is [Syncing to Google, Azure and Scaleway secret stores](../guides/cloud-secret-stores.md#google-secret-manager).

#### `flake.safix.googleSecretManager.project`

*Type:* null or string. *Default:* `null`.

The project's ID, passed as `--project`; required once a mapping is declared.

#### `flake.safix.googleSecretManager.location`

*Type:* null or string. *Default:* `null`.

The location of the project's regional secrets, passed as `--location`, or `null` for its global secrets, which are separate from them.

#### `flake.safix.googleSecretManager.account`

*Type:* null or string. *Default:* `null`.

The credentialed account to act as, passed as `--account`, or `null` for the CLI's active account.

#### `flake.safix.googleSecretManager.prefix`

*Type:* null or string. *Default:* `null`.

The name prefix under which a report lists secrets no mapping declares, or `null` to list nothing.

#### `flake.safix.googleSecretManager.mappings.<name>.googleSecretManager.name`

*Type:* string. *No default.*

The secret's name in the project: up to 238 letters, digits, underscores and hyphens, not beginning with a hyphen.

## Azure Key Vault

The guide is [Syncing to Google, Azure and Scaleway secret stores](../guides/cloud-secret-stores.md#azure-key-vault).

#### `flake.safix.azureKeyVault.vault`

*Type:* null or string. *Default:* `null`.

The vault's name, passed as `--vault-name`; required once a mapping is declared.

#### `flake.safix.azureKeyVault.subscription`

*Type:* null or string. *Default:* `null`.

The subscription, by name or ID, passed as `--subscription`, or `null` for the CLI's active one.

#### `flake.safix.azureKeyVault.prefix`

*Type:* null or string. *Default:* `null`.

The name prefix under which a report lists secrets no mapping declares, its case ignored, or `null` to list nothing.

#### `flake.safix.azureKeyVault.mappings.<name>.azureKeyVault.name`

*Type:* string. *No default.*

The secret's name in the vault: up to 110 letters, digits and hyphens, not beginning with a hyphen.
Key Vault ignores its case, so two mappings whose names differ only in case are refused as one address.

## Scaleway Secret Manager

The guide is [Syncing to Google, Azure and Scaleway secret stores](../guides/cloud-secret-stores.md#scaleway-secret-manager).

#### `flake.safix.scalewaySecretManager.project`

*Type:* null or string. *Default:* `null`.

The project's ID, passed as `project-id`; required once a mapping is declared.

#### `flake.safix.scalewaySecretManager.region`

*Type:* null or string. *Default:* `null`.

The region, passed as `region`; required once a mapping is declared.

#### `flake.safix.scalewaySecretManager.profile`

*Type:* null or string. *Default:* `null`.

The CLI profile, passed as `--profile`, or `null` for the CLI's active one.

#### `flake.safix.scalewaySecretManager.prefix`

*Type:* null or string. *Default:* `null`.

The beginning of a path under which a report lists secrets no mapping declares, or `null` to list nothing.

#### `flake.safix.scalewaySecretManager.mappings.<name>.scalewaySecretManager.name`

*Type:* string. *No default.*

The secret's name: 1 to 238 letters, digits, dots, underscores and hyphens.

#### `flake.safix.scalewaySecretManager.mappings.<name>.scalewaySecretManager.path`

*Type:* string. *Default:* `"/"`.

The path the secret is under: `/`, or segments of letters, digits, dots, underscores and hyphens that each follow a `/`.

## Doppler

The guide is [Syncing to Doppler and Infisical](../guides/doppler-and-infisical.md#doppler).

#### `flake.safix.doppler.project`

*Type:* null or string. *Default:* `null`.

The project's identifier, passed as `--project`; required once a mapping is declared.

#### `flake.safix.doppler.config`

*Type:* null or string. *Default:* `null`.

The config in that project, passed as `--config`; required once a mapping is declared.

#### `flake.safix.doppler.prefix`

*Type:* null or string. *Default:* `null`.

The name prefix under which a report lists secrets no mapping declares, the empty string for every one, or `null` to list nothing.

#### `flake.safix.doppler.mappings.<name>.doppler.name`

*Type:* string. *No default.*

The secret's name in the config: up to 183 letters, digits and `_/:.-`, not beginning with `-`.
`DOPPLER_PROJECT`, `DOPPLER_ENVIRONMENT`, `DOPPLER_CONFIG`, `DOPPLER_CLI` and names beginning with `DOPPLER_CLI_`, which Doppler reserves, are refused in any case.

## Infisical

The guide is [Syncing to Doppler and Infisical](../guides/doppler-and-infisical.md#infisical).

#### `flake.safix.infisical.address`

*Type:* string. *Default:* `"https://app.infisical.com"`.

The instance, an `http://` or `https://` URL, passed as `--domain` on every invocation.

#### `flake.safix.infisical.project`

*Type:* null or string. *Default:* `null`.

The project's id, passed as `--projectId`; required once a mapping is declared.

#### `flake.safix.infisical.environment`

*Type:* null or string. *Default:* `null`.

The environment's slug, passed as `--env`; required once a mapping is declared.

#### `flake.safix.infisical.path`

*Type:* string. *Default:* `"/"`.

The folder the secrets are in, passed as `--path`: `/`, or segments of letters, digits, underscores and hyphens that each follow a `/`.

#### `flake.safix.infisical.prefix`

*Type:* null or string. *Default:* `null`.

The name prefix under which a report lists secrets no mapping declares, the empty string for every one, or `null` to list nothing.

#### `flake.safix.infisical.mappings.<name>.infisical.name`

*Type:* string. *No default.*

The secret's name in the folder: up to 483 letters, digits and `_.-`, beginning with a letter or `_`.

## Fly.io app secrets

The guide is [Copying a value into Fly.io app secrets](../guides/fly-secrets.md).

#### `flake.safix.fly.mappings.<name>.fly.app`

*Type:* string. *No default.*

The Fly app the secret belongs to: lowercase letters, digits and hyphens, not beginning with a hyphen.

#### `flake.safix.fly.mappings.<name>.fly.name`

*Type:* string. *No default.*

The secret's name, which is the environment variable the app reads: letters, digits and underscores.

## Cloudflare Secrets Store

The guide is [Copying a value into Cloudflare Secrets Store](../guides/cloudflare-secrets-store.md).

#### `flake.safix.cloudflare.mappings.<name>.cloudflare.account`

*Type:* string. *No default.*

The id of the Cloudflare account holding the store, 32 lowercase hexadecimal digits.

#### `flake.safix.cloudflare.mappings.<name>.cloudflare.store`

*Type:* string. *No default.*

The store's id, 32 lowercase hexadecimal digits, as `wrangler secrets-store store list --remote` prints it.

#### `flake.safix.cloudflare.mappings.<name>.cloudflare.name`

*Type:* string. *No default.*

The secret's name in the store, which a binding names it by: letters, digits, hyphens and underscores.

#### `flake.safix.cloudflare.mappings.<name>.cloudflare.scopes`

*Type:* list of `"workers"`, `"ai_gateway"`, `"dex"`, `"access"`, `"containers"`, `"websearch"` or `"agents"`. *Default:* `[ "workers" ]`.

The Cloudflare services that may use the secret, set when safix creates it and never changed or compared afterwards; an empty list lets none.

## Cloudflare Workers

The guide is [Staging a Cloudflare Worker's secret](../guides/cloudflare-worker-secrets.md).

#### `flake.safix.cloudflareWorker.mappings.<name>.cloudflareWorker.account`

*Type:* string. *No default.*

The id of the Cloudflare account holding the Worker, 32 lowercase hexadecimal digits.

#### `flake.safix.cloudflareWorker.mappings.<name>.cloudflareWorker.worker`

*Type:* string. *No default.*

The Worker's script name, with its Wrangler environment where it has one: lowercase letters, digits, `_` and `-`, not beginning with `-`.

#### `flake.safix.cloudflareWorker.mappings.<name>.cloudflareWorker.name`

*Type:* string. *No default.*

The secret's name, which the Worker reads as `env.<name>`: letters, digits and underscores, not beginning with a digit.

## Vercel environment variables

The guide is [Copying a value into Vercel environment variables](../guides/vercel-environment-variables.md).
Two mappings that name one variable, of one branch or of none, for an environment they share are refused.

#### `flake.safix.vercel.mappings.<name>.vercel.team`

*Type:* null or string. *Default:* `null`.

The id of the team that owns the project, `team_` and letters and digits; `null` for a project of the token's own account.

#### `flake.safix.vercel.mappings.<name>.vercel.project`

*Type:* string. *No default.*

The project's name or id: letters, digits and `._-`, not beginning with `.` or `-`.

#### `flake.safix.vercel.mappings.<name>.vercel.name`

*Type:* string. *No default.*

The variable's name: letters, digits and underscores, not beginning with a digit.

#### `flake.safix.vercel.mappings.<name>.vercel.targets`

*Type:* list of `"production"`, `"preview"` or `"development"`. *No default.*

The environments the variable is for, at least one.

#### `flake.safix.vercel.mappings.<name>.vercel.branch`

*Type:* null or string. *Default:* `null`.

The Git branch the variable is for, allowed only where `preview` is the one environment; `null` for every branch.

## GitLab CI/CD variables

The guide is [Syncing with GitLab CI/CD variables](../guides/gitlab-variables.md).

#### `flake.safix.gitlab.address`

*Type:* string. *Default:* `"https://gitlab.com"`.

The GitLab instance, refused unless it is `https://` and a host, with no `/` at its end; an instance under a path, such as `https://example.com/gitlab`, is named with it.

#### `flake.safix.gitlab.prefix`

*Type:* null or string. *Default:* `null`.

The key prefix under which a report lists variables no mapping declares, in each project and group a mapping names, the empty string for every one, or `null` to list nothing.

#### `flake.safix.gitlab.mappings.<name>.gitlab.project`

*Type:* null or string. *Default:* `null`.

The project the variable belongs to: its full path, such as `acme/shop`, or its numeric id.
A mapping names either a project or a group.

#### `flake.safix.gitlab.mappings.<name>.gitlab.group`

*Type:* null or string. *Default:* `null`.

The group the variable belongs to: its full path or its numeric id.

#### `flake.safix.gitlab.mappings.<name>.gitlab.key`

*Type:* string. *No default.*

The variable's key, which is the name a job reads it by: 1 to 255 letters, digits and underscores.

#### `flake.safix.gitlab.mappings.<name>.gitlab.environment`

*Type:* string. *Default:* `"*"`.

The environment scope, part of the address: a key can hold another value in each scope.
A group's variable has a scope of its own only in GitLab's paid tiers.

#### `flake.safix.gitlab.mappings.<name>.gitlab.protected`

*Type:* boolean. *Default:* `false`.

Whether only jobs on protected branches and tags get the variable; set when safix creates it and never changed or compared afterwards, as `masked` and `hidden` are.

#### `flake.safix.gitlab.mappings.<name>.gitlab.masked`

*Type:* boolean. *Default:* `false`.

Whether GitLab masks the value in job logs, which it does only for a value of at least 8 characters without white space; any other value is refused before it is sent.

#### `flake.safix.gitlab.mappings.<name>.gitlab.hidden`

*Type:* boolean. *Default:* `false`.

Whether GitLab masks the value and never shows it again, safix included; refused with `gitlab-to-safix`.

## Heroku config vars

The guide is [Syncing with Heroku config vars](../guides/heroku-config-vars.md).

#### `flake.safix.heroku.mappings.<name>.heroku.app`

*Type:* string. *No default.*

The Heroku app, by name or id: lowercase letters, digits and hyphens.
Every change to one of its config vars restarts it.

#### `flake.safix.heroku.mappings.<name>.heroku.name`

*Type:* string. *No default.*

The config var's name, which is the environment variable the app reads: letters, digits and underscores, beginning with no digit, and neither with `HEROKU_` nor with `__`, which Heroku reserves.

## Mirrors

A mirror declares mappings for many entries at once.
Evaluation expands it into one ordinary mapping per selected entry on every target it names, named `<mirror>.<user>.<name>`, and `safix sync` and `safix audit` treat each one exactly as a hand-written mapping.

#### `flake.safix.mirrors`

*Type:* attribute set of mirrors. *Default:* `{ }`.

Evaluation refuses a mirror naming an undeclared user, group or scope, one covering nobody or naming no target, an expanded id a hand-written mapping already has, and an expanded mapping any rule of its target refuses, such as two mappings naming one address or a pull into a generated entry; the message names the mirror.

#### `flake.safix.mirrors.<name>.users`

*Type:* list of strings. *Default:* `[ ]`.

The users whose entries the mirror covers.

#### `flake.safix.mirrors.<name>.group`

*Type:* null or string. *Default:* `null`.

A declared group whose people the mirror covers as well, nested groups expanded; machines and services in it are not covered.

#### `flake.safix.mirrors.<name>.names`

*Type:* list of strings. *Default:* `[ "*" ]`.

Glob patterns over the names a covered user holds, owned or shared: `*` matches any run of characters and `?` one character.
An [`intermediary`](#flakesafixcataloguenameintermediary) entry is never mirrored, whatever it is named.

#### `flake.safix.mirrors.<name>.scopes`

*Type:* null or list of strings. *Default:* `null`.

The delivery scopes the mirror is narrowed to, from [`flake.safix.delivery.scopes`](#flakesafixdeliveryscopes) or a declaration file's `[scopes]`; `null` narrows nothing.
An entry is mirrored when one of the scopes lists it, a covered user holds a stored placement of it, and its name matches `names`; an entry that only someone else holds, or that is composed or extracted from another, gets no mapping.

#### `flake.safix.mirrors.<name>.<target>`

*Type:* null or a leg. *Default:* `null`.

One leg per store the mirror writes mappings for, under the option that target is declared by: `keepassxc`, `pass`, `bitwarden`, `onepassword`, and every `<target>` of [the other store targets](#the-other-store-targets).
clan has no leg, because its mappings name a machine and a generator in another flake.
A setting a target needs, such as `flake.safix.kubernetes.context`, is needed as soon as a leg expands into a mapping on it.

#### `flake.safix.mirrors.<name>.<target>.mode`

*Type:* one of the target's modes. *No default.*

The mode every mapping the leg expands into converges under; a mode the target refuses is refused here as well.

#### `flake.safix.mirrors.<name>.<target>.<target>`

*Type:* attribute set. *No default.*

The store half every expanded mapping declares, in the shape the target's own mappings take, with `{user}` and `{name}` in every string replaced by the entry's user and name.
Its attribute is the target's own option, except on `keepassxc`, where it is `kdbx`.
Two entries that reach one address are refused, so a template for more than one entry names `{name}`, and `{user}` where the mirror covers more than one person.
