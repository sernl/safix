# Proposal

## Why

safix has twenty verbs, most of them taking a user, an entry name, a bridge target and mapping, a rotation policy or a machine, and an operator types every one of those names from memory or copies it from `safix list`.
secretspec ships completion with dynamic secret, profile and scope names (`secretspec/src/cli/completion.rs` at `23ace6d`), and the comparison in `docs/notes/research/secretspec-comparison-2026-12.md` lists completions as candidate 8.
Two things make this more than a generated script here.
The argument parser is hand-written, one loop per verb in `crates/safix/src/main.rs`, with each verb's flags spelled only inside its own loop and its usage form in a local `FORM` constant, so a completion written beside it would drift the way the unknown-subcommand list once drifted from dispatch.
And every name lives behind a `nix eval` (`crates/safix-core/src/nix.rs`), which takes seconds, inside a repository whose declarations decide what text reaches the operator's interactive shell.

## What Changes

- A new verb, `safix completions <bash|zsh|fish|nushell>`, prints a completion script for that shell to standard output.
  Each script is a thin static shim that hands the words typed so far back to the binary and inserts what it prints; no verb, flag or name is written into a script.
- `safix completions --candidates -- <word>...` is the shim's callback: it prints the candidates for the last word, one per line, and exits zero whatever happens, with nothing on standard error.
  It is a flag of the listed verb rather than a hidden verb, so the subcommand set stays closed and nothing the binary accepts is undocumented.
- One grammar table, extending the existing `VERBS` table, becomes the only place a verb's flags, their values and its positional slots are spelled.
  The parsers recognise a flag only by looking it up there, the usage forms move into it unchanged, and the completion engine reads it; three checks hold the parser, the table and the help text to one another.
- Positional and flag values complete with users, entry names, bridge targets and mapping names, rotation policy names, machines, groups and subjects, and, once `toml-declarations` lands, profile and scope names.
  Values are never read: every candidate is a declaration name.
- Names that need a `nix eval` are cached per repository and declaration source in `$XDG_CACHE_HOME/safix/completion/` (or `$HOME/.cache/safix/completion/`), directory `0700`, files `0600`, owned by the caller, never inside the repository, keyed on the safix version, the evaluation target and the git state of the tracked tree; `SAFIX_COMPLETION_CACHE=off` disables it.
  A miss evaluates synchronously, and only on a slot whose verb would evaluate the same declarations when the line is run.
  A project declared in `safix.toml` and read by the Rust resolver is read directly and never cached.
- Every dynamic candidate must match a shell-inert alphabet, `[A-Za-z0-9_][A-Za-z0-9_.@+-]*`; any other name is not offered.
  Mapping identifiers and rotation policy names are Nix attribute names, which the declarations do not constrain today, so this matters before any TOML project exists.
- The Nix package installs all four scripts with `installShellCompletion` into the standard vendor directories.
- `docs/reference/cli.md` gains a `completions` section, `docs/reference/environment.md` the two variables, and the `safix -h` scaffold one line.

## Capabilities

### New Capabilities

None.
Completion is a verb of the command and its behaviour belongs with the other verbs.

### Modified Capabilities

- `safix-cli`: adds `completions` to the closed subcommand set, the single grammar the parser, help and completion share, the candidate protocol, the name cache, the shell-inert alphabet, and installation of the scripts by the package.

## Impact

- `crates/safix/src/main.rs`: `Verb` gains its usage form, a one-line summary and its forms (flags with value kinds, positional slots); every verb's flag loop and `parse_globals` look flags up in the table; no flag spelling remains outside the table module.
- `crates/safix/src/grammar.rs` (new): the table types and the global options.
- `crates/safix/src/complete/` (new): the engine, the name cache, the alphabet filter, and the four shims as `include_str!` sources (`safix.bash`, `_safix`, `safix.fish`, `safix.nu`).
- `crates/safix/src/usage.rs`: `COMPLETIONS` help and one scaffold line.
- `crates/safix/tests/completions.rs` (new) and `modules/flake/checks/cli.nix`: the probe, cache, hostile-name and per-shell checks.
- `modules/flake/rust.nix`: `installShellFiles` and a `postInstall` running the built binary, guarded on the build platform being able to execute it; a check that the four files are installed and equal the verb's output.
- `docs/reference/cli.md`, `docs/reference/environment.md`.
- No new crate: SHA-256 is `safix_core::digest`, JSON is the `serde_json` the command already uses for the picker's settings, and file ownership comes from `std` and the `rustix` features already enabled.
- No Nix module change and no new projection attribute: names come from attributes the runtime already evaluates (`placements`, `subjects`, `rotation`, `bridge`, `keepassxc`, `pass`, `bitwarden`, `onepassword`) and, after `toml-declarations`, `contract`.
