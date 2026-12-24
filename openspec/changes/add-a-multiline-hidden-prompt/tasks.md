# Tasks

## 1. The type

- [x] 1.1 Add `multiline-hidden` to the Nix prompt enum and `PromptKind::MultilineHidden`; mark `PromptKind` `#[non_exhaustive]` with `echoes` and `multiline`; spell it in the digest's canonical form.
- [x] 1.2 Read it in `prompt.rs`: unechoed, discarded, twice, `^D`-ended on a terminal; `EOF`-ended and once on a stream.
- [x] 1.3 Mark the other public enums that will plausibly grow `#[non_exhaustive]`.

## 2. Tests

- [x] 2.1 Unit-test both readers against a canonical-mode terminal stand-in and a stream, and the digest for the new kind.
  Verify `cargo test -j 2 -p safix-core --locked --lib -- secret:: definition::`.
  Done: 42 passed.
- [x] 2.2 Drive the prompt on a pseudo-terminal: twice, unechoed, joined; a trailing newline entered as an empty line; a mismatch refused; an interrupt restoring echo; and the stream form beside a later prompt.
  Verify `cargo test -j 2 -p safix --locked --test held_terminal`.
  Done: passed. Drill: keeping the final newline in `Secret::joined` turned the three joining tests red. Removing the prompt's own silencing alone stays green, because the run's hold also keeps echo off on these runs; recorded rather than observed for a run without the hold.

## 3. Documentation

- [x] 3.1 Document the type in `docs/reference/declarations.md` and `docs/guides/generators.md`.
- [x] 3.2 Verify `openspec validate add-a-multiline-hidden-prompt --strict`.
