# Tasks

## 1. Matching

- [x] 1.1 Match every masked value and its spellings across any split of the stream, release held bytes without losing state, and refuse more than 1 MiB of spellings.
  Verify `cargo test -j 2 -p safix-core --locked --lib deliver`.
  Done: 39 passed on the final code; the 9 of `deliver::redact` cover including every split boundary, a base64 spelling at every offset of a longer text, and a property test against a reference replacement.

- [x] 1.2 Release a held run of four or more bytes that begins a value as the mask, swallow the bytes that continue that value, show a byte that leaves it, and apply the rule at the end of the stream.
  Verify `cargo test -j 2 -p safix-core --locked --lib deliver::redact`.

## 2. The run

- [x] 2.1 Pipe the command's two output streams under masking, keep standard input, the process group, signal forwarding and the exit status, and close the pipes once the command exits.
  Verify `cargo test -j 2 -p safix --locked --test process_delivery`.
  Done: 33 passed on the final code, including a masked child keeping its status, one interrupt and one termination reaching it, a descendant holding the pipes open not holding the run, and the child seeing a pipe on standard output and the terminal on standard input.
- [x] 2.2 Mask by flag, by scope and by entry, honour `redact = false` and `--no-redact`, and refuse both flags together and a value set too large to mask before the command starts.
  Verify the same run.
  Done: passed.

## 3. Declarations, documentation and checks

- [x] 3.1 Read `redact` on entries and scopes in the Rust and nix resolvers and the editor schema, and project it into the contract.
  Verify `cargo test -j 2 -p safix --locked --test declaration_file` and the `contract` fixture of `safix-declaration-file-agreement`, which now declares `redact` on an entry, a profile override, and two scopes.
  Done: 17 passed.
- [x] 3.4 Declare `redact` on a nix entry (`flake.safix.users.<u>.private.<name>.redact`, `flake.safix.catalogue.<name>.redact`), carry it on the entry's placement, and read it where the contract does not cover the entry.
  Verify `cargo test -j 2 -p safix --locked --test process_delivery -- a_nix_entry_declared_redact`.
- [x] 3.2 State masking and what it is not in `safix run -h`, the `run` reference, the declaration-file reference, the process-delivery guide, the threat model and the refusal table.
- [x] 3.3 Verify `openspec validate mask-delivered-values-in-run-output --strict`.
