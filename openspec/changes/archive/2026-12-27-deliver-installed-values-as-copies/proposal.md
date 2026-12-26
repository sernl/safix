# Proposal

## Why

An installed entry is a symbolic link into the current generation.
Some programs refuse a key or a configuration file that is a link, and agenix offers `symlink = false` for them.
safix had no way to hand such a program a regular file.

## What Changes

- Entries and templates take `delivery = "link" | "copy"`, in the Nix options, in declarations (`flake.safix.catalogue.<name>.delivery`) and in `safix.toml` (`delivery`), on NixOS, home-manager, nix-darwin and Finix.
- A copy is written beside its destination with the entry's mode, owner and group, synced, and moved into place by a rename.
- A copy defaults to `<secretsMountPoint>/copy/<name>`; an explicit path must be on a filesystem no weaker than the store, and the installation refuses any other with `safix::install_copy_destination_unsafe` before it decrypts anything.
- The store records the copies it placed in `copies.json`, paths only; a copy never replaces a file the record does not list, a copy whose entry is gone is deleted after the next generation is published, and the nix-darwin removal deletes every copy the record lists.
- A copy inside the current-generation link is refused.
- The manifest entry and template gain `delivery`.

## Impact

- `crates/safix-core/src/install.rs`, `model.rs`, `error/{mod,code}.rs`, `declaration_file/{parse,merge,expand,resolve}.rs`.
- `modules/consume/{common,installer,darwin,finix}.nix`, `modules/flake/safix/{types,resolve,declaration-file}.nix`, `schema/declaration-file.schema.json`.
- `crates/safix/tests/install.rs`, `modules/flake/checks/{installer,installer-phases-vm,darwin,subjects,consumption}.nix`, `installer-manifest.json`.
- `docs/reference/{profile-options,declarations,declaration-file,refusals}.md`, `docs/reference/cli/migration-and-installation.md`, `docs/concepts/threat-model.md`, `docs/guides/{templates-and-services,nix-darwin}.md`.
