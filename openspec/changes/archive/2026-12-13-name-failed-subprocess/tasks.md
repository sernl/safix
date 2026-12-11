# Tasks

## 1. The cause

- [x] 1.1 Establish why `safix set` refused with "cryptographic subprocess failed" in a scratch consumer.
  `Identities::from_environment` and `keygen::identity_file` read `SOPS_AGE_KEY_FILE`, else `SAFIX_AGE_KEY_FILE`, else `$XDG_CONFIG_HOME/sops/age/keys.txt`, else `$HOME/.config/sops/age/keys.txt`, the order sops itself uses on Linux.
  The scratch HOME held the right identity, but the ambient `XDG_CONFIG_HOME` named a directory holding a different one, which took precedence.
  With `XDG_CONFIG_HOME` and `SOPS_AGE_KEY_FILE` unset, `set` and `get` succeeded; with `XDG_CONFIG_HOME` naming the other identity, `safix set` refused and `sops -d` on the same document failed with "Recovery failed because no master key was able to decrypt the file" and exit status 128.
  Not a defect in safix; the defect is that the refusal did not say so.
- [x] 1.2 Decide what the refusal may carry: sops quotes an input line it cannot parse, and for a dotenv or ini document that line can be a value, so standard error stays discarded and the cause is built from the command, its exit status and whether the data exchange completed.

## 2. The refusal

- [x] 2.1 In `crates/safix-core/src/ciphertext.rs`, build the cause of `Error::DocumentOperation` with `failure_cause`: the program's file name and first argument, then "exited with status N", "ended without an exit status" or "stopped exchanging data with safix"; for sops with status 128, the identity file given to the child or the three places safix looks; always the sentence saying standard error is not shown.
- [x] 2.2 Add `an_identity_that_opens_nothing_is_named_in_the_refusal` to `crates/safix/tests/declaration_file.rs`: a value set under the right identity, then `set` under a freshly minted other identity and under an empty `SOPS_AGE_KEY_FILE` with `XDG_CONFIG_HOME` pointing at an empty directory; both refusals name `sops set`, status 128 and the identity file or the search order, and neither carries the value being set.
  `cargo test -p safix --test declaration_file -- an_identity_that_opens_nothing`: 1 passed.
- [x] 2.3 Severity drill for 2.2: make the status-128 branch of `failure_cause` unreachable by setting `SOPS_NO_IDENTITY_OPENS` to 129.
  Observed: the test failed at the assertion naming the identity file ("the run does not say \"no identity in …/other-key.txt opens\""), and the refusal read "sops set exited with status 128 (its standard error is not shown, because it can quote a value)"; restored and compared with `cmp`.

## 3. Validation

- [x] 3.1 `openspec validate name-failed-subprocess --strict`.
  `Change 'name-failed-subprocess' is valid`, after splitting the identity clause into a requirement of its own to keep each requirement's text under the length the validator warns at.
