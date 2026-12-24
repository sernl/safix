---
title: "Commands: migration and installation"
---

This page describes `migrate`, which moves values from another tool's files into safix's or out of them, and `install`, the subcommand an activation runs.
What every subcommand shares is in [Command reference](../cli.md).

## migrate

```text
safix migrate <plan.json>
safix migrate --abandon <plan.json>
```

Executes a version-1 [migration plan](../migration-plan.md).
Each entry names a source and a destination, each with a path relative to the plan's directory, a format (`yaml`, `json`, `dotenv`, `ini`, `binary` or `age`) and a key, where an empty key selects the whole document.
The plan also names its source and target identities, the receipt to write, the deployment output to write and its target: `safix`, `sops-nix` or `agenix`.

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

### Options

```text
--abandon   discard an interrupted run's recorded outputs and its journal
```

### What it writes

The outputs the plan names, the receipt, a `migrate-receipt` document at the path the plan names, and the deployment output.
It commits nothing.

### Exit status

0 once the receipt is published, or the run abandoned.
An interrupting signal between steps rolls the run back as any other recoverable error does, and exits with the signal's own status.

### Refusals

`safix::migration_refused`, whose message names the plan field, output or journal record at fault.

## install

```text
safix install <manifest> [--check-mode=off|manifest|document] [--ignore-passwd] [--dry-run]
```

Installs a manifest: decrypts raw age or SOPS YAML, JSON, dotenv, INI and binary documents with the configured age, SSH or GnuPG identities, renders templates into a private generation, publishes it, then runs the service hooks of the values that changed.
This is what a NixOS activation script, a home-manager activation entry and a nix-darwin activation run, against a manifest safix's nix modules built.
The manifest is the whole input, including whether the install is user-scoped.

The installed files hold values in plaintext, each with the owner, group and mode its declaration sets, in the generation directory the profile options name; see [Profile options](../profile-options.md).
On NixOS that directory is on a ramfs mount by default, whose pages are never swapped; with `safix.installer.useTmpfs` it is tmpfs, whose pages can be written to swap.

`--check-mode=manifest` validates the schema, the version, every mode's octal parse and every owner and group, and opens no document.
`--check-mode=document` also opens each distinct document and verifies that every declared key is in it, from the public ciphertext structure: SOPS keeps mapping keys in the clear, and a raw age document is read only as a whole, by its header.
Neither check mode decrypts anything or needs a key, and neither proves that the runtime identities can decrypt.

`--ignore-passwd` skips every user, group and keys-group lookup and sets ownership to 0, for a check inside a nix build, where those users do not exist, and for a dry activation.

`--dry-run` validates, decrypts and renders into private staging without publishing live or external links, pruning generations or running service hooks, and removes the candidate afterwards.
`NIXOS_ACTION=dry-activate` implies it.

### Options

```text
--check-mode=off|manifest|document  how much of the manifest to verify, and stop;
                                    off, the default, installs
--ignore-passwd                     skip user and group lookups; owner 0
--dry-run                           decrypt and render, publish nothing
```

### What it writes

A new generation holding the installed files, the links that point at it, and the removal of older generations; then whatever the service hooks do.
An entry delivered as a copy is written as a regular file at its path instead of a link, and the store's record of copies, `copies.json`, names it; a copy whose entry is gone is deleted after the generation is published.
`--check-mode=manifest`, `--check-mode=document` and `--dry-run` publish nothing.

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
