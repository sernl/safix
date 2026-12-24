# Proposal

## Why

A command started by `safix run` can print a value it was handed: a configuration dump, a failed request in a test, a stack trace with its environment.
From there the value reaches a terminal's scrollback or a CI log, and safix has said nothing about the command's output.
secretspec 0.22 masks delivered values in the output of `secretspec run`; safix users asked for the same.
Masking is a filter over two streams and not containment, so it is opt-in and its limits are stated wherever it is offered.

## What Changes

- `safix run --redact` reads the command's standard output and standard error through pipes and replaces each masked value with `[REDACTED]` before copying it on; `--no-redact` masks nothing; giving both is a usage refusal.
- `redact = true` on a scope masks every run of it, `redact = true` on an entry masks it whenever a run decrypts it, and `redact = false` on an entry keeps it visible under any of the three; an extending file's scope replaces the setting of the scope it extends.
- The values masked are the delivered ones, every value one is composed or extracted from, and each file-delivered value's contents.
- Each value is matched as its bytes, without one trailing line break, in standard and URL-safe base64 with and without padding, percent-encoded with either case of hex, and JSON-escaped, at any split across the command's writes.
  A spelling shorter than 6 bytes is not matched, and nothing says so, since a notice would tell a reader the value is short.
- Output that may begin a value is held back at most 100 ms. A held run of four or more bytes that begins a value is then released as the mask, and the bytes that continue that value join it; a byte that leaves it is shown. A shorter run is released as itself with the matcher's state kept, so up to three leading bytes of a value can be shown and the rest is masked. The end of the output follows the same rule, and innocent output that begins like a value and stalls is shown as the mask.
- After the command exits, exactly what its pipes hold is copied and they are closed; a descendant holding them open does not hold the run.
- The command keeps its standard input, its process group and safix's signal forwarding; the exit status is its own.
  A pty was considered and rejected: a transparent one needs a new session for the command (`setsid`, `TIOCSCTTY` in the child, which `#![forbid(unsafe_code)]` rules out) and changes process-group and signal behaviour, and one on standard output alone breaks programs that set raw mode through it.
- Masked values over 1 MiB of spellings together are refused with `safix::redaction_too_large` after the access record and before the command starts.
- The matcher's tables are wiped when the run ends.
- The contract gains `redact` per entry and `redactedScopes`; the editor schema and both resolvers read the fields.

## Impact

- `crates/safix-core/src/deliver/redact.rs`, new; `deliver/mod.rs`, `deliver/child.rs`, `secret.rs`, `error/{mod,code,prose}.rs`, `declaration_file/{parse,merge,contract}.rs`, `model.rs`.
- `crates/safix/src/delivery.rs`, `grammar.rs`, `usage.rs`.
- `modules/flake/safix/declaration-file.nix`, `schema/declaration-file.schema.json`, `modules/flake/checks/declaration-file/fixtures/contract/safix.toml`.
- `docs/guides/process-delivery.md`, `docs/reference/cli/reading-values.md`, `docs/reference/declaration-file.md`, `docs/reference/refusals.md`, `docs/concepts/threat-model.md`.
- `crates/safix/tests/process_delivery.rs`, `crates/safix/tests/declaration_file.rs`.
- Breaking (library): `Delivery` gains `masked`; `Contract` gains `redacted_scopes`, serialised `redactedScopes`; `ContractEntry` gains `redact`.
