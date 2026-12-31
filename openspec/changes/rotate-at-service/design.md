# Design

## Context

`rotate` and `generate --regenerate` share one generator walk.
The current write can rename several files before Git accepts the commit.
That is not a safe place to change a password: a killed process can leave an incomplete checkout, and a lost reply says nothing about which password works.

## Goals and non-goals

Keep every credential the service can accept recoverable by the entry's readers throughout one rotation, including during recovery itself.
Use one durable checkout as the sole writer for each service credential, with a local exclusive lock that dies with the process.
This assumes working storage that honours flushes, stable readers and rules, an initially working credential, and a service that accepts a client-chosen replacement.
It does not protect against loss of the disk or keys, competing clones, out-of-band changes, malicious scripts, or a server that invalidates the old secret before issuing an unpredictable new one.

## Decisions

### Declare the service once

Use `generator.service` in Nix and `generate.service` in TOML, with nonempty `change` and `verify` scripts, optional `retire`, a separate `network` grant defaulting to false and `runtimeInputs` (`runtime_inputs` in TOML).
They describe one existing secret output, generated locally by a random type or an offline `command`.
The command can read `$old` to choose the other login and return one credential containing the login and password together.
Reject prompts, extra outputs and networked minting: a mint must not change the service before its output is safe.
Require a working value to be seeded before opting in.
Route regeneration through the same protocol and refuse other replacements, including imports and store pulls, before mutation.
A deadline is optional.

Use the existing Nix or native sandbox, including its tool checks, with no terminal and no writable host staging for service fragments.
Expose `$old` and `$new` as read-once file paths backed by anonymous pipes, not arguments, environment values or disk files.
Capture the command generator's result directly into a `Secret` and discard script diagnostics, including tracing.
Deny even loopback without an explicit grant on both platforms.
Require a host that keeps plaintext out of swap; a sandbox cannot control host paging or a service's logs.
Scripts must use private channels and authenticated connections and must not log credentials.
This keeps database drivers, authentication methods and API versions out of safix.

### Ask the service, not the previous process

`verify` is a read-only observation of both credentials at the authoritative endpoint: exit 10 for old only, 11 for both, 12 for new only and anything else for unknown, including neither.
Ordinary shell success cannot authorize promotion or deletion by accident.
A failed connection is never evidence of rejection.
`change` must atomically install exactly the candidate, leaving the old one valid if `retire` is declared.
`retire` must revoke exactly the old credential and preserve the new one.
Scripts must make repeats and delayed requests harmless, for example by checking the expected version under a service-side lock before mutating it.
A local lock cannot fence a request already sent.
Never infer success from the mutation's exit code, retry with a different candidate, or undo an unknown outcome.

| Durable state | Accepted credentials | Action |
| --- | --- | --- |
| Current only | Current | Mint and validate a distinct candidate, then commit it as pending. |
| Pending | Old only | Run change once, then observe again. |
| Pending, no retire | New only | Promote and remove the pending record. |
| Pending, retire declared | Both | Promote and keep the previous value. |
| Previous retained | Both | Wait for `safix rotate --retire USER NAME` to commit retirement intent. |
| Retirement authorized | Both | Run retire once, then observe again. |
| Retirement authorized | New only | Remove the previous value and intent. |

Every other observation stops with a stable refusal and the command to retry.
After a mutation, an unchanged result stops rather than looping.
An interrupted process can repeat any observation; it resumes unfinished work before considering a fresh mint, even if the stamp is no longer due.

### Make the recovery point durable

Use a versioned companion to the entry's definition record, placed by both resolvers in the same repository as the ciphertext and opaquely named in a vault.
It holds the phase, binding to the entry, rules and audience, and one encrypted value, never a plaintext checksum.
Use the entry's backend with fresh encryption to the declared readers, including recovery readers, and read back the candidate before use.
Check the SOPS recipients, or bind a raw age write to the ciphertext and declared audience as for the current value, without claiming age reveals its roster.
Sign the companion and its removal in the document statement, and cover scripts, tools and grants in both the signed declarations and definition digest.
Verify all of them before each use.

Before changing the checkout, durably write a private transaction record under Git's directory with the expected parent, affected paths and exact before and after images, including statements, never plaintext.
Use atomic rename and flush files and containing directories, and enable Git object and reference flushing.
Before the first service mutation require the pending commit, its encrypted files and the directory entries to be durable and read back from the committed tree.
A refused preparation cannot change the service.
A lost reply, full disk or refused promotion still leaves both values in the pending commit.
A promotion replaces the current value, definition and stamp together, retaining the encrypted old value instead of the candidate only for overlap.
Retirement changes no stamp.
Never remove the transaction record until the commit and any portable vault pointer are durable.
A flake vault still needs its usual lock update before deployment.

On restart, before normal dirty-tree and signature checks, finish only the recorded publication whose parent, index and files match the recorded states, or recognize the exact commit that already landed.
Refuse unrelated edits, changed branches, untrusted paths or foreign Git locks without discarding anything.
Keep the record through a second interruption, including between vault and declaration commits.
A completed commit is the end of that operation; a subsequent explicit rotation after cleanup is a new request.
A timer uses the new stamp instead.

### Keep delivery and custody separate

Only the current value is delivered or passed to dependent generators.
`get --pending` and `get --previous` select the other value explicitly and use the same reason checks and pre-decryption access log as `get`.
The unattended rotation itself reveals no value to the caller and follows the existing machine-facing log exclusion.
Block conflicting merges, moves, pruning, recipient and rule changes during a rotation rather than splitting the entry or exposing either credential to new readers.
A clean merge keeps the companion with its entry and records.
Removal means absence from the live tree; Git history and backups still contain ciphertext, which is why retirement must invalidate the old value at the service.

## Risks and trade-offs

- Single credential: existing consumers fail on their next authentication from change until deployment, including if publication needs recovery.
  Warn before mutation and schedule downtime.
- Overlap: deploy the promoted revision with `safix deploy` or normal rebuilds, reload consumers and check every client before authorizing retirement.
  Neither a successful deployment nor elapsed time proves that all clients switched.
  The timer reports a retained credential and starts no further rotation for it; it may resume an already authorized retirement.
- The scripts are trusted code and the service must honour their conditional writes.
  Test real service behaviour and lost replies, not just script exit codes.

## Migration

Seed and test the current login, add the declaration, review signed rule changes and use the usual rotation command.
Finish any open rotation before removing the declaration or changing readers.
Never roll back a service change by checking out an older commit.
