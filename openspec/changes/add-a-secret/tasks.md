# Tasks

## 1. Add an entry

- [x] 1.1 Parse the command, ask for details on a terminal and refuse values in arguments.
- [x] 1.2 Insert declarations without rewriting TOML or Nix and check them with the project resolver.
- [x] 1.3 Use the existing value writers, signing and vault paths, and undo failed publication.

## 2. Exercise the command

- [x] 2.1 Exercise stored and generated entries, readers, rotation and profiles.
- [x] 2.2 Exercise cancellation, invalid input and refused commits.
- [x] 2.3 Update the tutorials, checked examples, help, reference and changelog.
- [ ] 2.4 Add `--expires` and cover future, past, invalid and malformed dates in both formats once the resolvers support expiry.
- [x] 2.5 Run against release binaries and distribution tools on Ubuntu and macOS, in a NixOS VM and on macOS with the Nix modules.
