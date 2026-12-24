# Proposal

## Why

clan's prompt `persist` stores a prompted answer as the generator's file of the same name without a script: it adds the file and prepends `cat "$prompts/<name>" > "$out/<name>"` to the script (`modules/clan/export-modules/generic-generator.nix`, `promptToFile` and `filePromptNames`).
safix had no equivalent, so a prompted secret needed a one-line script and a sandbox to run it in.

## What Changes

- A prompt declares `persist = true` in nix; its answer is written byte for byte to `$out/<name>` before the script runs.
- The prompt's name must name an output of the generator, the entry or one of its `files`; evaluation refuses it otherwise.
  Unlike clan, safix does not add the file: a further output is a registry entry in its own right, with its own placement.
- A `hidden` or `multiline-hidden` answer persisted into an output with `secret = false` is refused at evaluation.
- A script generator whose every output is persisted needs no script, and runs nothing in the sandbox; the evaluation's "neither a script nor a type" refusal and its `$out`-reference rule no longer apply to it.
- The digest's canonical form writes a `promptPersist` line only for a persisted prompt, so no existing record moves.
- `model::Prompt` gains `persist`, a breaking addition to a public struct; `inputs::Tree::persist_prompt` writes the output.
- Not in `safix.toml`: it declares no prompts, by the rules stated in `docs/reference/declaration-file.md` ("a script generator is declared in nix only" and "safix asks for no value from a declaration"); `safix set` stores a typed value there.

## Impact

- `modules/flake/safix/types.nix`, `resolve.nix`; `modules/flake/checks/generators.nix` and `generators/guide-prompted.nix`.
- `crates/safix-core/src/model.rs`, `definition.rs`, `generate.rs`, `inputs.rs`.
- `docs/reference/declarations.md`, `docs/guides/generators.md`.
- `crates/safix/tests/held_terminal.rs`.
