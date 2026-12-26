# Proposal

## Why

In safix 0.6.1 the SSH keys offered for a SOPS file and for a raw age file differed: sops found `~/.ssh/id_ed25519` and `id_rsa` by itself, and age was given only `SAFIX_AGE_SSH_KEY_PATHS`.
A file encrypted to the same SSH recipient opened in one format and not the other, and the SOPS side could not be told to offer nothing.

## What Changes

- **BREAKING** One rule decides the SSH keys offered to sops and age alike: `SAFIX_AGE_SSH_KEY_PATHS` where set, none where set and empty, otherwise `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, otherwise `~/.ssh/id_ed25519` and `~/.ssh/id_rsa` that exist.
- **BREAKING** Every sops child runs with `HOME` and `XDG_CONFIG_HOME` set to `/var/empty`, so sops reads no `~/.ssh` key and no default `keys.txt` safix did not choose; `SOPS_AGE_SSH_PRIVATE_KEY_CMD` is removed from every sops child and from a `safix run` command.
- On macOS with `XDG_CONFIG_HOME` unset, the default identity file is `~/.config/sops/age/keys.txt` and then `~/Library/Application Support/sops/age/keys.txt`, where the sops of 0.6.2 found it by itself, and `safix keygen` appends to the one in force.
- **BREAKING** One age identity file is offered: sops no longer reads the default file beside the one a variable names.
- A read or write no identity opens is refused naming what was offered, where each kind was looked for, any default key a variable replaced and the variables that name an identity; `safix get` and `safix view` then exit 1 rather than with sops's status 128.
- `SOPS_AGE_KEY` now reaches raw age on standard input as well as sops.
- The secretspec claim passes `SOPS_AGE_SSH_PRIVATE_KEY_FILE` and `SAFIX_IDENTITY_ORDER`.
- The environment reference states the default, which is ambient, and how to declare the list in a home-manager profile.

## Impact

- `crates/safix-core/src/offer.rs`, `ciphertext.rs`, `deliver/child.rs`, `provider/claim.rs`, `keygen.rs`, `sops/mod.rs`, `fix.rs`.
- `docs/reference/environment.md`.
- `crates/safix/tests/identity_offer.rs`.
