# Proposal

## Why

clan's generators declare four prompt types, and safix read three of them: `hidden`, `line` and `multiline`.
A clan generator that asks for a pasted key with `multiline-hidden` could not be ported, and a multi-line secret such as a PEM key could only be read with echo on.
Adding the type changes `safix_core::model::PromptKind`, a public enum that was not `#[non_exhaustive]`, which is a library break the versioning policy places in a minor release.

## What Changes

- `multiline-hidden` joins the prompt types, in the Nix option enum and in `PromptKind::MultilineHidden`.
  On a terminal it is read with echo off and pending input discarded, as a hidden line is, twice, each entry ended with `^D`; the value is the lines joined by newlines, which is clan's rule (`clan_lib/vars/prompt.py`, `get_input`).
  Two entries that differ are refused with `safix::entries_differ`.
  On a stream it is the lines up to one reading `EOF`, joined the same way, asked once.
- `PromptKind` is `#[non_exhaustive]` and gains `echoes` and `multiline`, which a reader decides how to read by.
- `TypedKind`, `ciphertext::Format`, `deliver::format::Format`, `import::Format`, `access::Verb`, `sandbox::Backend`, `enroll::custody::Transport` and `provider::request::Call` are `#[non_exhaustive]`, so the next variant each will plausibly gain is not another break.
- `Secret::read_until_end_of_input` and `Secret::read_joined_until_marker` read the two forms.
- The generator-record digest spells the new kind `multiline-hidden`; only entries that adopt it change digest.
- `safix.toml` declares no prompts and is unchanged.

## Impact

- `crates/safix-core/src/model.rs`, `definition.rs`, `secret.rs`, and the eight enums above.
- `crates/safix/src/prompt.rs`.
- `modules/flake/safix/types.nix`.
- `docs/reference/declarations.md`, `docs/guides/generators.md`.
- `crates/safix/tests/held_terminal.rs`; unit tests in `secret.rs` and `definition.rs`.
