---
title: "Commands: migration and installation"
---

This page describes `migrate`, which moves values from another tool's files into safix's or out of them and writes the plan for doing so, and `install`, the subcommand an activation runs.
What every subcommand shares is in [Command reference](../cli.md).

## migrate

```text
safix migrate <plan.json>
safix migrate --abandon <plan.json>
safix migrate plan --from <agenix|agenix-rekey|sops-nix> --out <directory>
    [--rules <file>] [--hosts <file>|--flake <directory>] [--sops-config <file>]
    [--subjects <file>] [--holder <user>] [--rename <source>=<name>]...
    [--source-identity <file>]... [--target-identity <file>]...
```

The first form executes a version-1 [migration plan](../migration-plan.md), the second discards an interrupted run of one, and the third writes a plan from another tool's configuration.
Since `plan` is a word of its own, a plan file of that name is executed as `safix migrate ./plan`.

### Executing a plan

Each entry names a source and a destination, each with a path relative to the plan's directory, a format (`yaml`, `json`, `dotenv`, `ini`, `binary` or `age`) and a key, where an empty key selects the whole document.
The plan also names its source and target identities, the receipt to write, and its deployment target: `declared`, `safix`, `sops-nix` or `agenix`.
Under every target but `declared` it names a deployment output too, the declaration module the run writes, and the run follows the journal described here.

Identities are explicit: `ageKeyFile`, `ageSshKeyPaths` and `gnupgHome`.
Ambient keys cannot satisfy target verification.
Every candidate must decrypt byte-identically through the target identities before any output is published.
An output that already exists is refused, and sources are kept on every path, abandonment included.
A deployment behaviour the target cannot express is refused rather than dropped: agenix keeps no templates or service hooks, and an early-user entry is published as an ordinary agenix entry, because agenix installs every secret before users are created.
The agenix output is written for agenix 0.18.0 or later.
Native sops-nix needs whole binary files for a binary or intentionally empty value, rather than safix's keyed byte envelope.

Before the first output lands, the run writes a journal at `<receipt>.journal`, naming the plan by a digest of its bytes and directory, and records each output as it is published: its path, its file identity and a digest of its bytes.
The journal is removed once the receipt is published, so a completed migration leaves none.
Running the same plan while its journal exists resumes that run: each recorded output is re-verified, by identity, bytes and, for ciphertext, a fresh decryption, then kept, and the rest are published.
A journal written for another plan is refused, naming both plans, and a recorded output whose identity or bytes changed is refused by name and left in place.

`--abandon` removes exactly the outputs the journal records, provided each still matches its record, then the staging directories the journal names, then the journal.

Each value is decrypted into the memory of `safix` and its `sops` or `age` children, and staged in a private directory the run removes; the outputs are ciphertext.

### Into declared entries

With `deploymentTarget` set to `declared`, each value lands in an entry this repository already declares, in nix or in `safix.toml`, and the plan names no path for it: a destination is a `user`, and the entry's `name` is the one that person holds it under.
The plan's `recipients` have to equal the audience the declarations give the entry.
The run finds the repository as every other subcommand does and honours `--entry` and `--profile`.
Every value is written to a candidate and read back through the target identities before any is moved into place, and then the receipt is written and the values are committed in one commit.
A failure before that commit puts every file back, so no journal is written and `--abandon` refuses such a plan.
An entry that already holds the source's value is reported and left; one that holds another value is refused.
[Migrating into declared entries](../migration-plan.md#migrating-into-declared-entries) has the fields and the receipt.

### Writing a plan

`safix migrate plan` reads agenix's rules file and, where given, the hosts' `age.secrets`; or the hosts' `age.rekey` and `age.secrets`; or the hosts' `sops.secrets` and the metadata of the files they name.
It writes `plan.json`, with `declared` as its target, `declarations.nix` and `declarations.toml` into the existing `--out` directory.
It reports any omitted templates or reason for withholding the TOML file.
It decrypts nothing, commits nothing and replaces no file.
Review the declarations, add them to the repository and commit them, run `safix fix` for the policy, then execute the plan.
[Generating a plan](../migration-plan.md#generating-a-plan) says what each tool contributes, how each public key becomes a subject and what is not carried.

### Options

```text
--abandon                  discard an interrupted run's recorded outputs and its journal
--from <tool>              agenix, agenix-rekey or sops-nix
--out <directory>          an existing directory to write the plan and declarations into
--rules <file>             agenix's rules file; required with --from agenix
--hosts <file>             a Nix file evaluating to the hosts' configurations
--flake <directory>        a local flake whose hosts are read, instead of --hosts
--sops-config <file>       .sops.yaml, read for the names of its keys
--subjects <file>          the TOML file naming each public key
--holder <user>            who holds an entry several people or none can open
--rename <source>=<name>   the entry name for one source; repeatable
--source-identity <file>   an identity file the plan decrypts with; repeatable
--target-identity <file>   an identity file the plan verifies with; repeatable
```

### What it writes

| Run | Files | Commit |
| --- | --- | --- |
| A plan whose target is `safix`, `sops-nix` or `agenix` | The outputs, the receipt and the deployment output the plan names | None; commit them yourself |
| A plan whose target is `declared` | The declared entries' ciphertext, their stamp records and the receipt | One, `chore(safix): migrate N entries from <plan file>`, holding the ciphertext and the records; the receipt is left uncommitted, and nothing is committed when every value was already held |
| `safix migrate plan` | `plan.json`, `declarations.nix` and sometimes `declarations.toml` | None |
| `--abandon` | Nothing; it removes what the interrupted run recorded | None |

The receipt is a `migrate-receipt` document at the path the plan names.

### Exit status

0 once the receipt is published, the plan written, or the run abandoned.
An interrupting signal between steps rolls the run back as any other recoverable error does, and exits with the signal's own status.

### Refusals

`safix::migration_refused`, whose message names the plan field, output or journal record at fault, or, from `safix migrate plan`, the key, host or name it could not place.
A bare `safix migrate plan` is refused with `safix::usage`, which names both the options it takes and `./plan`.

## install

```text
safix install <manifest> [--check-mode=off|manifest|document|signed] [--ignore-passwd] [--dry-run] [--managed]
safix install --retire [--user]
```

Installs a manifest: decrypts raw age or SOPS YAML, JSON, dotenv, INI and binary documents with the configured age, SSH or GnuPG identities, renders templates into a private generation, publishes it, then runs the service hooks of the values that changed.
This is what a NixOS activation script, a home-manager activation entry and a nix-darwin activation run, against a manifest safix's nix modules built.
The manifest is the whole input, including whether the install is user-scoped.

The installed files hold values in plaintext, each with the owner, group and mode its declaration sets, in the generation directory the profile options name; see [Profile options](../profile-options.md).
On NixOS that directory is on a ramfs mount by default, or with `safix.installer.useTmpfs` on tmpfs mounted `noswap`; neither is paged out to swap, and hibernation writes both to the resume device.
At home scope on Linux it is under the session's runtime directory, a tmpfs whose pages can be written to swap.

`--check-mode=manifest` validates the schema, the version, every mode's octal parse and every owner and group, and opens no document.
`--check-mode=document` also opens each distinct document and verifies that every declared key is in it, from the public ciphertext structure: SOPS keeps mapping keys in the clear, and a raw age document is read only as a whole, by its header.
`--check-mode=signed` also verifies the signatures against a plan the Nix build supplies on standard input.
With `-` instead of a manifest it checks the public outputs alone.
None of these checks decrypts anything, needs a private key or proves that the runtime identities can decrypt.

`--ignore-passwd` skips every user, group and keys-group lookup and sets ownership to 0, for a check inside a nix build, where those users do not exist, and for a dry activation.

`--dry-run` validates, decrypts and renders into private staging without publishing live or external links, pruning generations or running service hooks, and removes the candidate afterwards.
`NIXOS_ACTION=dry-activate` implies it.

`--managed` records the files placed by a module so a later switch can remove them without a new manifest.
`--retire` removes recorded files that have not been replaced and unmounts the empty system store.
`--retire --user` acts only on the current account's installation.

### Options

```text
--check-mode=off|manifest|document|signed  how much to verify; off installs
--ignore-passwd                           skip user and group lookups; owner 0
--dry-run                                 decrypt and render, publish nothing
--managed                                 record the installation for removal
--retire                                  remove recorded installation files
--user                                    retire the current account's installation
```

### What it writes

A new generation holding the installed files, the links that point at it, and the removal of older generations; then whatever the service hooks do.
An entry delivered as a copy is written as a regular file at its path instead of a link, and the store's record of copies, `copies.json`, names it; a copy whose entry is gone is deleted after the generation is published.
`--check-mode=manifest`, `--check-mode=document`, `--check-mode=signed` and `--dry-run` publish nothing.

### Exit status

0 once the generation is published and the hooks have run.

### Refusals

| Code | When |
| --- | --- |
| `safix::manifest_unreadable`, `safix::manifest_unparsable`, `safix::manifest_version_unknown` | The manifest cannot be read, or is not a version this reads |
| `safix::manifest_mode_unparsable`, `safix::manifest_owner_unknown`, `safix::manifest_group_unknown` | A mode, owner or group in it is invalid |
| `safix::manifest_key_missing` | A declared key is absent from its document |
| `safix::install_document_unparsable`, `safix::install_decrypt_failed` | A document cannot be parsed, or decrypted with the identities configured |
| `safix::identity_key_file_unreadable`, `safix::install_ssh_key_unconvertible` | An identity cannot be read, or an SSH key cannot be converted to age |
| `safix::install_runtime_dir_unknown`, `safix::install_mount_failed` | A user-scope install has no runtime directory, or the memory-backed mount failed |
| `safix::install_ssh_key_command_failed` | The SSH key command failed, printed nothing, or printed a key that does not convert |
| `safix::install_copy_destination_unsafe` | A copy is declared on a filesystem weaker than the store |
| `safix::machine_pending` | The machine is declared `pending`; refused before the store is touched, in a dry run too, after printing the recipient to declare |
