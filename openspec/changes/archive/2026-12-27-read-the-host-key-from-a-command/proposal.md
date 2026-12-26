# Proposal

## Why

A host whose SSH private key is held by something that prints it on request, such as a TPM tool, had to write it to a file before safix could use it.
sops-nix and agenix read only key files.

## What Changes

- `safix.identity.sshKeyCommand`, at every scope, names an argument vector whose program is an absolute path.
- The installer runs it with an empty standard input, reads its standard output into memory, and hands the key to `ssh-to-age -private-key` on its standard input; the key is in no file and no argument vector, and its age form goes to the identity file on the store.
- A command that cannot run, exits non-zero, prints nothing, or prints a key that does not convert refuses with `safix::install_ssh_key_command_failed`.
- The command is an explicit identity, so host-key derivation is off where it is set.
- The manifest gains `ageSshKeyCommand`.

## Impact

- `crates/safix-core/src/install.rs`, `error/{mod,code}.rs`.
- `modules/consume/{common,installer,darwin,home,finix,nixos}.nix`.
- `crates/safix/tests/install.rs`, `docs/reference/{profile-options,refusals}.md`, `docs/concepts/threat-model.md`, `docs/guides/unattended-hosts.md`.
