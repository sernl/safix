# Tasks

## 1. The declaration

- [x] 1.1 Add `persist` to the Nix prompt option and `model::Prompt`, and the two evaluation refusals; accept an empty script when every output is persisted.
- [x] 1.2 Write the answer to `$out/<name>` before the script, and run nothing for a script generator without a script.
- [x] 1.3 Write `promptPersist` into the digest's canonical form for a persisted prompt only.

## 2. Tests

- [x] 2.1 Hold the evaluation rules and the guide's sample in `checks.safix-generators`.
  Verify `nix build .#checks.x86_64-linux.safix-generators`.
  Done: built.
- [x] 2.2 Mint through a persisted prompt with no script, and with a script deriving from it.
  Verify `cargo test -j 2 -p safix --locked --test held_terminal -- persist`.
  Done: 2 passed. Drill: dropping the copy in `mint` turned both red.
- [x] 2.3 Pin the digest of a prompt that does not persist to its form before the field existed.
  Done: `a_prompt_that_does_not_persist_digests_as_before` passed.

## 3. Documentation

- [x] 3.1 Document `persist` in `docs/reference/declarations.md` and `docs/guides/generators.md`.
- [x] 3.2 Verify `openspec validate persist-a-prompted-answer --strict`.
