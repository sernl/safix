# Proposal

## Why

safix encrypted only to X25519 and hybrid recipients, SSH keys, PGP fingerprints and the card plugin's `age1yubikey1` recipients.
A key held by a TPM, a FIDO2 key or a Secure Enclave reaches age through a plugin, `age-plugin-<name>`, and safix refused every such recipient by its shape.
Running any plugin found on `PATH` is not an answer: a plugin runs with the operator's identity on every write to every audience that names it.
So the plugins a repository encrypts to have to be declared, with whether each needs a person present, and a key of one has to be enrollable the way a card is, as a proven recovery recipient.

## What Changes

- `flake.safix.agePlugins.<name>.{interactive,generate}` and `[age_plugins.<name>]` in `safix.toml` declare a plugin by the name its recipients carry; both resolvers read the table, the editor schema describes it, and the declared set with the card plugin beside it is published as `flake.safix.lib.agePlugins`.
  `yubikey`, `pq`, `tag` and `tagpq` cannot be declared.
- A recipient of an undeclared plugin is refused wherever it appears with `safix::recipient_kind_undeclared`.
  An interactive plugin's recipient (the default) is refused as anyone's primary recipient with `safix::hardware_recipient`; a plugin declared `interactive = false` may be one.
- `safix enroll <user> --plugin <name> [--identity <file>] [--recipient <age1…>] [--anchor <name>]` enrolls a plugin key: the plugin's declared generator, an identity file, or a default identity for a plugin that decrypts with `age -d -j <name>`.
  It appends the identity line to the identity file `keygen` appends to, adds the recipient to the person's `recoveryRecipients`, re-wraps, commits, runs clan and the hook, and proves the key by opening one of the person's files with the identity line alone.
  New refusals: `safix::plugin_is_the_card`, `safix::plugin_no_generator`, `safix::plugin_generate_failed`, `safix::plugin_identity_unreadable`, `safix::plugin_anchor_unusable`.
- `packages.safix.withAgePlugins [ … ]` is the packaged command with further plugins on its `PATH`.
- A test stand-in, `safix-age-plugin-stub`, speaks the C2SP age plugin protocol with no device behind it; real age and real sops talk to it.

## Impact

- `crates/safix-core/src/recipient.rs`, new; `enroll/plugin.rs`, new; `adduser.rs`, `ciphertext.rs`, `declaration_file/{parse,resolve,merge,expand,mod}.rs`, `nix.rs`, `workspace.rs`, `error/{mod,code,prose}.rs`.
- `crates/safix/src/{main,grammar,usage}.rs`, `crates/safix/tests/support/age-plugin-stub.rs`, `crates/safix/tests/recipient_kinds.rs`, `crates/safix/tests/declaration_file.rs`.
- `modules/flake/safix/{default,resolve,declaration-file}.nix`, `modules/flake/rust.nix`, `modules/flake/checks/declaration-file.nix` and its fixtures, `modules/flake/checks/integration.nix`.
- `schema/declaration-file.schema.json`.
- `docs/reference/declarations.md`, `docs/reference/declaration-file.md`, `docs/reference/cli/people-and-identities.md`, `docs/reference/refusals.md`, `docs/guides/hardware-keys.md`.
