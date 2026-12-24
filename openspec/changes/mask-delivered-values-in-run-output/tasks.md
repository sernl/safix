# Tasks

## 1. Matching

- [x] 1.1 Match every masked value and its spellings across any split of the stream, release held bytes without losing state, and refuse more than 1 MiB of spellings.
  Verify `cargo test -j 3 -p safix-core --locked --lib deliver`.
  Done: 44 passed on the final code; the 14 of `deliver::redact` cover every split boundary, a base64 spelling at every offset of a longer text, a property test against a reference replacement, and a real child through the pump.

- [x] 1.2 Release a held run of four or more bytes that begins a value as the mask, swallow the bytes that continue that value, show a byte that leaves it, and apply the rule at the end of the stream.
  Verify `cargo test -j 3 -p safix-core --locked --lib deliver::redact`.
  Done: 14 passed. Drill: releasing every held run as itself turned 8 red: the value stalled before its last byte with and without the remainder, every encoded spelling, the divergence after a masked stall, the property test, the pump's held prefix, and the real child that writes the last byte only after the test, having seen the mask, closes a pipe. The descendant test also went red under the drill, where its write end stayed writable; the likely cause, not observed directly, is the stalled child inheriting that test's pipe ends, so the pump's pipes are now close-on-exec.

## 2. The run

- [x] 2.1 Pipe the command's two output streams under masking, keep standard input, the process group, signal forwarding and the exit status, and close the pipes once the command exits.
  Verify `cargo test -j 3 -p safix --locked --test process_delivery`.
  Done: 34 passed on the final code, including a masked child keeping its status, one interrupt and one termination reaching it, a descendant holding the pipes open not holding the run, and the child seeing a pipe on standard output and the terminal on standard input.
- [x] 2.2 Mask by flag, by scope and by entry, honour `redact = false` and `--no-redact`, and refuse both flags together and a value set too large to mask before the command starts.
  Verify the same run.
  Done: passed.

## 3. Declarations, documentation and checks

- [x] 3.1 Read `redact` on entries and scopes in the Rust and nix resolvers and the editor schema, and project it into the contract.
  Verify `cargo test -j 2 -p safix --locked --test declaration_file` and the `contract` fixture of `safix-declaration-file-agreement`, which now declares `redact` on an entry, a profile override, and two scopes.
  Done: 17 passed.
- [x] 3.4 Declare `redact` for the nix form: superseded by `declare-delivery-in-the-nix-form`, which declares it once per entry in `flake.safix.delivery` and removes the per-holder placement field this change first added.
- [x] 3.2 State masking and what it is not in `safix run -h`, the `run` reference, the declaration-file reference, the process-delivery guide, the threat model and the refusal table.
- [x] 3.3 Verify `openspec validate mask-delivered-values-in-run-output --strict`.
