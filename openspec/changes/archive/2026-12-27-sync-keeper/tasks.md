# Tasks

## 1. The target

- [x] 1.1 Read the source of Keeper Commander 18.2.1 for its one-shot command, its JSON, its lookup order, its mask and what a login that would ask says, and run the package for the signed-out answer and the JSON.
- [x] 1.2 Write the adapter: the first read as the login check, standard input closed, the working directory `/`, another object and the mask refused, and every write refused.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- keeper`.
  Done: 2 passed; 0 failed.
- [x] 1.3 Drive the pull, the other objects, the mask, both login failures and the refused modes through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test keeper_cli`.
  Done: 5 passed; 0 failed.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.keeper.mappings`, reserve the word, and refuse every mode but `keeper-to-safix` and an address that is not a UID at evaluation.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/keeper.md`, the CLI reference section, the refusal rows and the environment variables, with where the package comes from and what was not observed.
- [x] 3.2 Verify `openspec validate sync-keeper --strict`.
  Done: valid.
