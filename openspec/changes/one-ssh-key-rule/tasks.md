# Tasks

## 1. One rule

- [x] 1.1 Offer the same SSH keys to sops and age, and start every sops child with `HOME` and `XDG_CONFIG_HOME` at `/var/empty`.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer -- one_ssh_rule`.
  Done: the default key, the empty list and a named key behaved the same for a SOPS file and a raw age file.

## 2. Documentation

- [x] 2.1 State the rule, its ambient default and how to declare it in the environment reference.
- [x] 2.2 Verify `openspec validate one-ssh-key-rule --strict`.
