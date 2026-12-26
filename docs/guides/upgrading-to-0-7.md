---
title: "Upgrading to 0.7"
---

## What this page does

This page takes a repository on safix 0.6.2 to 0.7.0, in order, with the edit or command of each step and what you should see.
At the end `safix check` reports no drift, every host installs its values, and `safix sync` converges your stores as before.

Most repositories need steps 1 to 3, 7 and 9.
The other steps each begin with the case they are for, so skip a step whose case is not yours.
No encrypted file has to be rewritten to upgrade, and identities you hold keep working.

If you are on a release before 0.6.2, read the entries between it and 0.6.2 in the [changelog](../../CHANGELOG.md) first; 0.6.1 asks you to run `safix fix` once and, after some removals, to replace values.

## Step 1: leave 0.6.2 in a settled state

With the 0.6.2 command, in the repository:

```console
$ git status --short
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

`git status` should print nothing.
Resolve any drift now, so that what `check` reports after the upgrade comes from the upgrade.

If you declare two-way mappings, run `safix sync` as well and settle each `conflict` it reports.
A mapping whose two sides agree carries over with nothing to decide.

## Step 2: update the flake input and the command together

The command and the flake module have to come from the same release.
Pin the input to the release and update the lock:

```nix
safix.url = "github:sernl/safix/v0.7.0";
```

```console
$ nix flake update safix
```

Then install the command from the same release, with one of the ways the [README](../../README.md#install) gives:

```console
$ nix profile install github:sernl/safix/v0.7.0#safix
$ safix --version
safix 0.7.0
```

If only one of the two moved, every command that reads the declarations refuses with `safix::nix_schema_mismatch`, which names the version of the command.
Update the command on every machine that runs safix against this repository, including CI runners.

A project with a `safix.toml` and no Nix updates the command alone.

## Step 3: replace `neededForUsers`

Find every use:

```console
$ grep -rnE 'neededForUsers|needed_for_users' --include='*.nix' --include='*.toml' .
```

Edit each line:

| 0.6.2 | 0.7.0 |
| --- | --- |
| `neededForUsers = true;` | `neededFor = "users";` |
| `neededForUsers = false;` | delete the line |
| `needed_for_users = true` in `safix.toml` | `needed_for = "users"` |
| `needed_for_users = false` in `safix.toml` | delete the field |

Look also at modules `safix migrate` generated for the `safix` target, which set the option under `safix.importedSecrets`.
Leave `neededForUsers` in a migration plan as it is: the plan's field keeps its name.
Leave `sops.secrets.<name>.neededForUsers` too, which is sops-nix's own option.

A use you miss fails evaluation and names itself:

```text
flake.safix.users.alice.private.login-hash.neededForUsers was replaced in safix 0.7.0: write neededFor = "users" for an entry installed before user creation, and remove neededForUsers = false, which is the default
```

The installed path does not change: an early entry is still under `/run/safix-for-users`.

## Step 4: declare the age plugins your recipients use

This step is for a repository with a recipient of the form `age1<plugin>1…` other than `age1yubikey1…`, `age1pq1…` and the tagged `age1tag1…` and `age1tagpq1…`.

```console
$ grep -rnoE 'age1(tpm|se|fido2-hmac|tag|tagpq|yubikey)1' --include='*.nix' --include='*.toml' .
```

Declare each plugin by the name in its recipients:

```nix
flake.safix.agePlugins = {
  tpm.interactive = false;
  fido2-hmac = { };
};
```

or in `safix.toml`:

```toml
[age_plugins.tpm]
interactive = false
```

`interactive` says whether decrypting needs a person present, and is true unless you say otherwise.
A plugin you leave out is named by the refusal, which says it is not declared.

A recipient that needs a person present cannot be anyone's own `recipient`.
This holds for `age1yubikey1…`, for tagged recipients and for every plugin left interactive.
If evaluation says that a person or machine "declares as its own recipient one that needs a person present to decrypt", move that key to the person's `recoveryRecipients` and declare a recipient that decrypts unattended:

```nix
flake.safix.users.alice = {
  recipient = "age1…";
  recoveryRecipients.card.key = "age1yubikey1…";
};
```

Then run `safix fix` to re-wrap to the new audience.

A tagged recipient in the audience of a SOPS file blocks every write to that file with `safix::tag_recipient_needs_sops` while your sops is 3.13.3 or earlier.
Remove it from that audience, or keep the value in a raw age file (`format = "age"`) and use age 1.4.0 or later.

## Step 5: rename mappings and fix the ones evaluation refuses

This step is for a repository that syncs with other stores.

A mapping can no longer be named after one of the new targets:

```text
secret-service lastpass protonpass dashlane bws passbolt keeper sops-file age-dotenv
gopass passage ejson kubernetes macos-keychain setec openbao hashicorp-vault
aws-secrets-manager aws-parameter-store google-secret-manager azure-key-vault
scaleway-secret-manager doppler infisical fly cloudflare
```

If one is, `nix flake check` fails and names it, for example "is named 'gopass', which sync and audit read as a target keyword rather than a mapping name".
Rename the attribute under `flake.safix.<target>.mappings`, and the word in any script that passes it to `safix sync` or `safix audit`.
The far side of the mapping stays as it is, so nothing moves in the store.

If you set `flake.safix.declarationFile`, a mapping declared in nix that breaks a rule of its target now stops evaluation with `safix::declaration_invalid` rather than failing a flake check alone.
Correct the mapping the message names.

If you mirror 1Password through a Connect server, with `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` both set, only `1password-to-safix` mappings are served.
Run the other modes with the two variables unset and `op` signed in.

## Step 6: remove empty templates

This step is for a host with a `safix.templates.<name>` whose `content` is `""`.
Evaluation refuses it, saying the template "sets neither file nor content".
Remove the template, or give it text.

## Step 7: evaluate, check and prune

```console
$ nix flake check
$ safix check
```

Expect `safix::check::generated_orphan` if you ever removed or renamed a generated entry:

```text
state/safix/definitions/alice/old-token was generated for a declaration that no longer names it.
```

These files hold no secret.
List and remove them, and answer the one question:

```console
$ safix prune
safix: 2 generated file(s) no declaration names, which this removes in one commit:

    state/safix/definitions/alice/old-token
    state/safix/definitions/alice/old-token.stamps

  remove all 2? [y/N] y
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

Do this before CI moves to 0.7.0, because `safix check` exits 1 while such a file is there.
If a listed file is one you still need, restore the declaration that names it instead.

## Step 8: check which identities safix finds

safix now hands sops every identity itself, and sops finds none on its own.
Read one SOPS value and one raw age value you can open today:

```console
$ safix get alice db-password > /dev/null
```

A read that no identity opens is refused with a list of where safix looked, one line for each kind:

```text
safix looked for an identity in the order file,plugin,ssh,pgp, which is the default:

  file: /home/alice/.config/sops/age/keys.txt
  plugin: none in the identity file or SOPS_AGE_KEY
  ssh: /home/alice/keys/other, which SAFIX_AGE_SSH_KEY_PATHS names; not /home/alice/.ssh/id_ed25519, because SAFIX_AGE_SSH_KEY_PATHS replaces the default keys
  pgp: none; GNUPGHOME and SAFIX_GNUPGHOME are unset, and there is no /home/alice/.local/share/safix/gnupg and no /home/alice/.gnupg
```

The causes that come from the upgrade are these:

- `SAFIX_AGE_SSH_KEY_PATHS` is set and does not name `~/.ssh/id_ed25519` or `~/.ssh/id_rsa`, which sops used to try regardless.
  Add the key, with `:` between paths: `export SAFIX_AGE_SSH_KEY_PATHS="$HOME/.ssh/id_ed25519:$HOME/keys/other"`.
- `SAFIX_AGE_SSH_KEY_PATHS` is set to the empty string, which now offers no SSH key.
  Unset it for the default keys.
- You relied on `SOPS_AGE_SSH_PRIVATE_KEY_CMD`.
  safix removes it; name the key's file in `SAFIX_AGE_SSH_KEY_PATHS`.
- You hold identities in two files.
  safix offers one: the file `SOPS_AGE_KEY_FILE` names, else the one `SAFIX_AGE_KEY_FILE` names, else the default, where sops used to read the default `keys.txt` beside the one it was given.
  Put the identities in one file.
- On macOS, with `XDG_CONFIG_HOME` unset, you have both `~/.config/sops/age/keys.txt` and `~/Library/Application Support/sops/age/keys.txt`.
  The first is the one offered, so copy the identities of the second into it.
  A file under `~/Library/Application Support` alone is still found and needs nothing.
- Your identity file is encrypted with `age -p`, and the run has no terminal.
  The refusal is `safix::identity_passphrase_needs_terminal`; give that run an unencrypted identity file through `SAFIX_AGE_KEY_FILE`.
- The refusal names another failure than an identity that does not open the file, such as a damaged file.
  safix stops there instead of trying the identities after it, as 0.6.2 did with several SSH keys; correct what it names.

At a terminal, safix asks for the passphrase of an encrypted identity file once per run.
In 0.6.2 sops asked, through gpg-agent where one answered, and gpg-agent no longer remembers the passphrase between runs.
`safix keygen`, `safix init` and `safix enroll` do not append to such a file.

If you registered the secretspec endpoint by hand and set `SAFIX_IDENTITY_ORDER` or `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, run `safix provider register` again so that secretspec passes them on.

[Which identity decrypts](../reference/environment.md#which-identity-decrypts) states the whole rule.

## Step 9: update scripts and automation

Go through each script and CI job that runs `safix`:

| If it | Do this |
| --- | --- |
| mints an identity with `safix keygen` or `safix init` and needs a classic `age1…` recipient | Add `--classic` |
| opens files encrypted to a hybrid recipient with sops older than 3.12.0 or age older than 1.3.0 | Update them, or keep the identity classic |
| mints one with an `age-keygen` older than 1.3.0 | Update age, or add `--classic` |
| sets the home-manager option `safix.identity.generateKey` for new profiles that share raw age files with machines | Set `safix.identity.generateKeyKind = "classic"` |
| types an answer to a yes/no question before the question appears | Pass `--yes`, or wait for the question |
| types a value for a `line` or `multiline` prompt before the prompt appears | Wait for the prompt |
| runs `safix generate` or `safix rotate` with `<person> <entry>` for an entry someone else granted that person | Name the owner, as the refusal does: `safix generate <owner> <entry>` |
| branches on `safix get` or `safix view` exiting 128 when no identity opens a file | Branch on a non-zero status, or on `safix::document_operation`; the run exits 1 |
| passes `safix adduser` or `safix init --recipient` a recipient copied by hand | Copy it whole from `safix keygen --show`, because its checksum is checked |
| branches on `safix::document_operation` for a raw age file that mixes hybrid and classic recipients | Branch on `safix::raw_age_recipients_mixed`, which `safix fix` now reports too, before it writes |
| migrates from a plan file named `plan` | Write `safix migrate ./plan` |
| checks `--json` output against a saved copy of a schema | Save the schemas again with `safix schema <name>` |

An `ssh-rsa` recipient under 2048 bits is refused with `safix::rsa_recipient_too_small`.
Generate a new key, declare its public half and run `safix fix`.

## Step 10: run the first sync

This step is for a repository with two-way mappings, or with one entry mapped to several stores.

A two-way mapping writes its record of the last agreement in a new format, which older releases do not read.
Upgrade every machine that runs `safix sync` against the same store before the first run that writes.
A machine left on 0.6.2 reports `conflict` for such a mapping once its two sides differ, and writes nothing.

Compare first, then converge:

```console
$ safix audit
$ safix sync
```

`safix audit` ends with an `across stores:` table when an entry is mapped to more than one store.
In 0.7.0 those mappings are judged together:

- one store that changed reaches safix and every other store in the same run;
- two stores that changed to different values report `conflict` on every mapping of the entry, and nothing is written;
- a store that cannot be read withholds the entry, and the others report `safix::sync_group_incomplete`.

To settle a conflict, put the value you want in every store that moved, or run `safix sync <target> <mapping>`, which judges that mapping alone.

An existing record stays an unsalted digest until its mapping next writes an agreement.
If somebody can read a mapping's companion entry and not the mapped value, and the value is one a person could guess, replace the value; the run that carries the new value to the store also replaces the record.

## Step 11: deploy the hosts

Build and switch as you do for any change:

```console
$ sudo nixos-rebuild switch --flake .#web
```

The entries should be at the paths they had.
A host that installs nothing new needs no other edit: `delivery` stays `"link"`, `neededFor` stays `"services"`, and host-key derivation still reads ed25519 keys alone.

A profile that sets `safix.identity.generateKey` also gets `<keyFile>.pub` beside its key file, holding the public recipient.

## Step 12: update code that uses safix-core

This step is for a program that depends on the `safix-core` library.
Set the dependency to the 0.7.0 tag and follow the compiler:

- Add a wildcard arm to a match on `PromptKind`, `TypedKind`, `ciphertext::Format`, `deliver::format::Format`, `import::Format`, `access::Verb`, `sandbox::Backend`, `enroll::custody::Transport`, `provider::request::Call` or `nix::Attribute`.
- Add arms for the new variants to a match on `Code`, `FindingCode`, `bridge::Target` or `sync::Outcome`.
- Replace `pass::run`, `bitwarden::run` and `onepassword::run` with `sync::run`, given the target; it returns `sync::Runs`, whose reports use `sync::Outcome` where `pass::Outcome` and `onepassword::Outcome` were.
- Drop uses of `sync::FORMAT`, `pass::FORMAT`, `bitwarden::memory_of`, `bitwarden::Bitwarden::recorded`, `Sops::update_keys_command`, `Sops::rotate_command` and the sync modules' `commit_subject`, which are no longer public and have no replacement.
- Adapt an implementation of `endpoint::Endpoint`, a call of `endpoint::judge` and a reader of `audit::Report` to their new shapes.
- Pass `generate::Select` to `generate::run`, the identity kind to `keygen::run`, a function that finds the workspace to `migrate::run`, the identities to `Sops::decrypt_document_json`, and the directories to place a dependency under to `inputs::Tree::add_dependency`; take the question to write in `adduser::Confirm::scaffold`.
- Handle the `Result` of `Identities::from_environment`.
- Fill in the new public fields where you build an `Identities`, `Placement`, `Prompt`, `Generator`, `GovernedFiles`, `Contract`, `ContractEntry`, `deliver::Delivery`, `enroll::Options` or a type of the `install` manifest.
- Fill in `minted_by` in place of `generated` where you build or match `Error::SourceHasNoValue` or `Error::SyncSourceEmpty`, and `minted_by` in `Error::NoGenerator` and `rotate::Due`.
- Rename `needed_for_users` to `needed_for`, and `init::Request`'s `hybrid` to `classic` with the opposite meaning.

## After the upgrade

Nothing below is needed to run 0.7.0.

- Your identity stays classic until you replace it; [Moving to a hybrid identity](identity-backup.md#moving-to-a-hybrid-identity) has the steps.
  Stay classic if you share raw age files with a machine or hold a hardware recovery key, because age cannot encrypt one file to both kinds.
- [Syncing to password managers](syncing-password-managers.md) covers mirrors and the hub, and [the documentation index](../index.md) lists a guide for each new store.
- [Handing secrets to a process](process-delivery.md) covers `--redact` and the credential helpers.
- [Templates and services](templates-and-services.md) covers copies and the activation and initrd phases.

## Going back to 0.6.2

Move the flake input and the command back together and undo the edits of steps 3 and 4.
Declarations that use an option 0.7.0 added have to go as well, because 0.6.2 does not know them.
A two-way mapping whose record 0.7.0 rewrote reports `conflict` on 0.6.2 when its sides differ; settle it with a one-way mode.
An encrypted file 0.7.0 wrote opens with 0.6.2, given an identity in its audience.
