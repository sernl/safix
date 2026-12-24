# Tasks

## 1. The refusal

- [x] 1.1 Refuse a run that chooses a mapping whose mode writes 1Password when both Connect variables are set, before `op` is run; skip `op whoami` and the listing there.
- [x] 1.2 Make the stand-in for `op` answer `item get` alone when both variables are set, and test a pull, an audit of a mapping that writes, each refused mode, and one variable alone.
  Verify `cargo test -j 3 -p safix --locked --test onepassword_path`.
  Done: 14 passed; 0 failed.

## 2. Documentation

- [x] 2.1 State it in the environment reference, the refusal reference and the guide, with what was not observed.
- [x] 2.2 Verify `openspec validate refuse-1password-writes-through-connect --strict`.
  Done: valid.
