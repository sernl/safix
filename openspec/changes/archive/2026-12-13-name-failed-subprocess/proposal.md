# Proposal

## Why

When sops or age fails inside a value operation, `safix` refused with `safix::document_operation` and the cause "cryptographic subprocess failed".
That cause named neither the program nor how it ended, so a person could not tell a missing identity from a malformed document or a crashed tool.

The commonest case is an identity file that opens nothing.
sops reads `SOPS_AGE_KEY_FILE`, else `$XDG_CONFIG_HOME/sops/age/keys.txt`, else `$HOME/.config/sops/age/keys.txt`, and `safix` hands its child the same choice.
An ambient `XDG_CONFIG_HOME` pointing at another person's or another project's identity makes `set` and `get` fail with exit status 128 from sops, and the refusal gave no hint of it.

The subprocess's standard error cannot simply be carried into the refusal: sops quotes an input line it cannot parse, and for a dotenv or ini document that line can be a value.

## What Changes

- The cause of `safix::document_operation` for a failed subprocess names the program and its first argument, and says whether it exited with a status, ended without one, or stopped exchanging data with `safix`.
- When sops exits with status 128, the status it uses when no identity opens a document's data key, the cause also names the identity file the child was given, or, when none was, the three places `safix` looked, in order.
- The cause always says that the subprocess's standard error is not shown and why.
- Standard error is still discarded; no subprocess output enters a refusal.
- The refusal code is unchanged, so nothing that matches on it breaks.
  The wording of its cause changes; no surface treats that wording as stable.

## Impact

- `crates/safix-core/src/ciphertext.rs`: the cause is built from the command, its exit status and whether the data exchange completed.
- `crates/safix/tests/declaration_file.rs`: one integration test.
- `docs/reference/refusals.md` already says the refusal names the operation, the path and a diagnostic carrying no plaintext, which still holds.
