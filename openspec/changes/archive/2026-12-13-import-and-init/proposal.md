# Proposal

## Why

A project that already keeps its secrets in a plaintext `.env` file has no way into safix except typing each value through `safix set`, and no way to declare its entries without writing declarations by hand.
secretspec closes the same gap with `init --from` and `import --delete-source` (`docs/notes/research/secretspec-comparison-2026-12.md`, finding 3), and safix has reserved the word `import` for it since the retirement of `export` (`docs/reference/cli.md`, "Verbs retired, reserved, or narrower here than in clan").
With `safix.toml` (change `toml-declarations`) and `safix run` (change `process-delivery`) a project with no Nix can now use safix, so the onboarding path is the remaining step between an existing `.env` and a running process that reads its values from custody.

## What Changes

- New verb `safix import <source> [<user>]` reads a dotenv file, a flat JSON object, or standard input (`-`), matches each key to the declared entry whose delivery variable is that key, and writes each value through the same path `safix set` writes through, one entry and one commit at a time.
  It never overwrites a value an entry already holds, refuses keys no declaration covers unless `--declare` adds them to `safix.toml`, and prints no value at any point.
- `safix import --delete-source` removes the source file only after every key in it is accounted for and every written entry has been decrypted from its committed file with the importing person's identity and compared byte for byte with the source; the file is unlinked, not overwritten, and the run says that a file ever committed to git stays in history and that the remedy for its values is rotation.
- New verb `safix init [--from <dotenv>]` scaffolds `safix.toml` for a project that declares nothing: the project, one person with their recipient (minting an identity first when the machine has none), and one declaration per variable named in the dotenv file, names only.
  It writes `.sops.yaml` from those declarations and commits the two, so the first `import` needs no `fix`.
  In a repository with a flake, it writes the same file and prints the one line that points the Nix surface at it; it edits no Nix file.
- New form `safix set --missing [<user>]` prompts, on a terminal, for every required entry the person holds that has no value and no generator, one commit per value; `check` stays read-only.
- A hand-written dotenv reader joins the library with a committed corpus and a differential test against the shell's own reading of the accepted subset; it is a fuzz target of the `fuzz-parsers` change.
- `toml_edit`'s `display` feature is enabled so `--declare` edits `safix.toml` in place, preserving its comments and formatting; no new crate is added.
- The reserved-verb paragraph for `import` in the help and the CLI reference is replaced by the verb's own documentation; `export` stays retired.
- New refusal codes for each new refusal, listed in `docs/reference/refusals.md`.

## Capabilities

### New Capabilities

- `onboarding`: bringing an existing project's plaintext secrets under custody: scaffolding declarations from a dotenv file's names, importing its values entry by entry, the verification that gates deleting the source, and the disclosure of what deleting cannot undo.

### Modified Capabilities

- `safix-cli`: the reserved-verb requirement's `import` scenario becomes the record of a built verb, and `set` gains the `--missing` form.

## Impact

- `crates/safix-core/src/import.rs` and `crates/safix-core/src/import/{dotenv,json}.rs` (new): source readers, the import plan, the per-entry write through `set::run_committing`, the verification and the deletion.
- `crates/safix-core/src/init.rs` (new): the scaffold, the identity step through `keygen`, the policy write and the commit.
- `crates/safix-core/src/set.rs`: the `--missing` walk over the person's valueless entries.
- `crates/safix-core/src/declaration_file` (owned by `toml-declarations`): one in-place insertion function used by `--declare`.
- `crates/safix-core/src/error/`: new variants and codes.
- `crates/safix/src/main.rs` and `crates/safix/src/usage.rs`: two verbs in `VERBS` and the top-level help, the `set --missing` form, and the reserved-verb paragraph.
- `docs/reference/cli.md`, `docs/reference/refusals.md`, and a new guide `docs/guides/onboarding-an-existing-project.md`.
- `modules/flake/checks/cli.nix`: new end-to-end checks, each with a severity drill.
- Dependencies: no new crate; the `display` feature of `toml_edit`, which `toml-declarations` adds to the closure.
- Plaintext exposed by design: `import` reads values the operator already holds in plaintext and hands each to `sops` or `age` over a pipe, as `set` does; `init` reads the source's names and discards its values unread by any output; neither writes plaintext anywhere.
