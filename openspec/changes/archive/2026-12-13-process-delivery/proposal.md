# Proposal

## Why

safix serves only Nix hosts: a development shell, a one-off command or a CI job gets its secrets only by piping `safix get` once per entry (`docs/notes/research/secretspec-comparison-2026-12.md`, "What safix lacks", item 1).
secretspec's `run` and `export` show the shape a process-scoped delivery takes, and its defaults show what safix must not copy: the whole profile when no scope is named, `as_path` files in the disk-backed temporary directory, and plaintext printed to a terminal without a word.
With `toml-declarations` giving a non-Nix project a declaration file and a contract projection, delivery to one process is the verb that makes that declaration useful.

## What Changes

- A new verb `safix run [<user>] <selection> [--allow-disk-staging] [--inherit-identity] -- <command> [args...]` decrypts the selected entries and starts exactly one child process with them, as environment variables or as files under the run's memory-backed staging root; the child's exit status is `run`'s exit status.
- A new verb `safix env [<user>] <selection> --format shell|dotenv|json|gha [--allow-terminal]` prints the selected entries in one format; `gha` masks every value in the runner log before appending it to the file `$GITHUB_ENV` names.
- Selection is always explicit: exactly one of `--scope <scope>`, `--only <entry>` (repeatable) or `--all`, with no default.
- An entry's environment variable is the contract's `variable` (derived from the entry name, or the declaration's `variable` override); names the loader or the shell interprets as code, and names beginning `SAFIX_`, are refused, as are two selected entries sharing one variable.
- `required`, `default`, presence groups, `as_path`, `encoding`, `extract` and `composed` from the contract are applied at delivery; `run` and `env` never generate or write a value, and refuse a missing required value naming `safix generate` or `safix set`.
- The child's environment is the operator's, less the variables of held entries the selection excludes and less the identity variables safix itself reads (unless `--inherit-identity`); values never reach an argument vector, safix's own environment, a refusal or a log.
- `SIGTERM` is forwarded to the child; `SIGINT`, `SIGQUIT` and `SIGHUP` are forwarded only when the terminal did not already deliver them; every exit path, including the child's `SIGKILL`, removes the staging root.
- Plaintext staging gains `run`'s file-shaped delivery in its enumeration, files at mode `0400`, removal on hangup and quit as well as interrupt and termination, a sweep of roots a killed run left behind, and a disk-backed location that exists on darwin under the existing acknowledgement.
- **BREAKING** for the stated rule, not for any existing invocation: the runtime's absolute that no plaintext reaches a child's environment gains one bounded exception, the delivery child of `run`, and the help no longer says that no verb delivers a value on an ongoing basis.
- Output redaction of the child's stdout and stderr is not built; the design records why.

## Capabilities

### New Capabilities

- `process-delivery`: selecting entries for one process, naming their variables, applying the contract's delivery fields, the child's environment, file-shaped delivery, signals and exit status, the four `env` formats, and what each exposes by design.

### Modified Capabilities

- `safix-cli`: `run` and `env` join the closed subcommand set and the `--entry` rule; the pipe requirement names delivery as its exception; the retired-and-reserved help stops claiming that no verb delivers a value.
- `plaintext-staging`: the enumeration names `run`'s file-shaped delivery; delivered files are read-only to their owner; hangup and quit remove the root; a root left by a killed run is swept by the next; the acknowledged disk-backed location exists on darwin.
- `rust-runtime`: the requirement that no plaintext reaches a child except through a pipe gains the delivery child as its one exception, with the type-level guard that keeps every other child unchanged.

## Impact

- Code: a new module `crates/safix-core/src/deliver/` (selection, variable naming, the delivery pipeline, the child, the four formats); `crates/safix-core/src/secret.rs` (one environment egress); `crates/safix-core/src/staging.rs` and `scratch.rs` (read-only files, the stale-root sweep, the darwin location); `crates/safix/src/abort.rs` (forwarding while a delivery child runs, hangup and quit); `crates/safix/src/main.rs` and `usage.rs` (two verbs); `crates/safix-core/src/error/` (new refusal codes).
- Tests: new integration targets `crates/safix/tests/process_delivery.rs` and `crates/safix/tests/env_formats.rs`, unit tests in the new module, and checks wired in `modules/flake/checks/process-delivery.nix`.
- Docs: `docs/reference/cli.md` (two sections and the retired-verbs paragraph), `docs/reference/environment.md`, `docs/reference/refusals.md`, and a guide `docs/guides/process-delivery.md` carrying the exposure table.
- Dependencies: none added; signals use `signal-hook` and `rustix` already in the closure, encodings extend the in-house `base64.rs`, and JSON uses `serde_json`.
- Depends on `toml-declarations` for `safix.lib.contract`, `--profile` and the `variable` override, and is consumed by `reason-and-audit-log` (`--reason` on both verbs), `shell-completions` (flag table) and `import-and-init` (the variable rule).
