# Tasks

## 1. The installer

- [x] 1.1 Write a copy as a regular file at its path, replaced by a rename, with the entry's mode and ownership, and record it in `copies.json`.
  Verify `cargo test -j 2 -p safix --locked --test install -- copy`.
- [x] 1.2 Refuse a copy over a file the record does not list, a copy inside the generation link, and a copy on a filesystem weaker than the store.
  Verify `cargo test -j 2 -p safix-core --locked --lib install` and the integration test that leaves a foreign file untouched.
- [x] 1.3 Delete a copy whose entry is gone after publishing, and leave a path some entry now links.
  Verify the unit test of `retire_copies` and the integration tests of a stale copy and of a link-copy transition.

## 2. Declarations and modules

- [x] 2.1 Declare `delivery` on entries, templates, catalogue entries and `safix.toml` declarations, with the same default in the Nix and Rust readers and the schema.
- [x] 2.2 Delete the recorded copies in the nix-darwin removal.
- [x] 2.3 Hold a copy on a booted NixOS host and its removal by a switch in `safix-installer-phases-vm`.

## 3. Documentation

- [x] 3.1 State the placement rules, the record, what happens to a stale copy and the new refusal in the profile options, refusals, threat model and guides.
- [x] 3.2 Verify `openspec validate deliver-installed-values-as-copies --strict`.

## 4. Placement and samples

- [x] 4.1 Refuse a copy on a disk filesystem before anything is decrypted.
  Verify `cargo test -j 3 -p safix --locked --test install -- a_copy_on_a_disk_filesystem`.
- [x] 4.2 State that a copy never survives a reboot on linux or at system scope on darwin, what a disabled module leaves, and the darwin home-scope exception.
- [x] 4.3 Show a template read from a file and delivered as a copy in `examples/services/hosts/web.nix`, held by `safix-examples-services` and `safix-guide-templates-and-services-snippets`.
