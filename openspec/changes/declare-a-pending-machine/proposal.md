# Proposal

## Why

A grant to a machine with no recipient is refused at evaluation.
A host that mints its own identity at its first boot has no recipient until it has booted, so its first deployment has to be written without its secrets and without the services that read them, and rewritten afterwards.

## What Changes

- `flake.safix.machines.<name>.pending`, accepted only while the machine's `recipient` is null.
  A grant to a pending machine is accepted, and its files are encrypted to the rest of their audience.
- The configuration of a pending machine evaluates and builds with every installed path known, before any value exists.
- Its installer refuses with `safix::machine_pending` in every form, before it touches the store, after printing the recipient the host decrypts with.
- An entry installed before users are created, in the initrd or for the boot loader is refused at evaluation on a pending machine.
- `safix check` reports `safix::check::machine_pending`, lists the files that wait, and fails until the machine is enrolled.
- `safix set`, `generate` and `rotate` say which pending machine cannot read what they wrote.
- No dummy value, placeholder recipient or placeholder ciphertext is added.

Nothing changes for a repository that declares no pending machine: its projection is byte for byte what it was.

## Impact

- `modules/flake/safix/{types,resolve,default}.nix`, `modules/consume/common.nix`.
- `crates/safix-core/src/pending.rs`, new, and `install.rs`, `check.rs`, `set.rs`, `generate.rs`, `upload.rs`.
- `schema/check.schema.json`: one more finding code.
- `docs/guides/unattended-hosts.md`: one path for a new host; `examples/new-host/`, new.
- `checks.safix-pending-machine`, `checks.safix-pending-machine-vm`, `checks.safix-guide-unattended-hosts-snippets`.
