---
title: "The access log"
---

This page lets you read what the access log records, where it lives, when a run must give a reason, and who can change any of that.

## What it records

safix records every time it begins to reveal a value to a caller, in a file you own.
The verbs that reveal one are `get`, `view`, `edit`, `run`, `env`, `credential`, the provider endpoint and `identity backup`.
`install`, `sync`, `audit`, `generate`, `rotate` and the check `import --delete-source` makes before deleting its source decrypt for a host, a bridge or a verification rather than for a person asking, and write no record.

```console
$ safix log -n 2
TIME                  VERB  MODE   HOLDER  ENTRY                    OUTCOME  AGENT  REASON
2026-12-11T23:07:34Z  run   named  alice   database_url,stripe_key  allowed  omp    docs
2026-12-11T23:07:36Z  env   named  alice   database_url,stripe_key  allowed  omp    docs
```

## What a record holds

One JSON line per access, written and flushed before a value is decrypted, carrying `"schema": "access-log-record/1"`.
It holds the time, the verb, how the value was reached (`named`, `preview` or `chosen`), the holder, the entry or entries, the outcome and any refusal code, the reason and where it came from, the uid, `USER`, the coding agent detected, the parent process id and the repository path.
Where `run`, `env` or `get` read a value from a mapped store because safix held none, the record also names, for each such entry, the store that answered; it is written once the store has answered and before any value is delivered.
A `run` record also holds the first word of the command started, and nothing after it.
Where the run asked for values that nothing stores, its record names those entries as `asked`, and is written once they are answered and before anything is decrypted; a run refused before then leaves none for them.
A `credential` record holds the protocol answered, `aws`, `cargo` or `terraform`, in the same field.
No value, and no digest or encoding of one, is ever recorded.
Entry names, holder names, repository paths and reasons are themselves metadata a reader learns something from, so treat the file as sensitive.
`schema/access-log-record.schema.json` is the record's published shape; `safix log --json` prints the stored lines byte for byte.

## Where it lives

The log is `$XDG_STATE_HOME/safix/access.jsonl`, falling back to `$HOME/.local/state`, created 0600 in a 0700 directory and never followed through a symbolic link.
Writers take an exclusive lock on `access.lock` beside it.
When an append would pass 1 MiB the file is renamed to `access.jsonl.1`, replacing an earlier one, so the newest records are the ones kept.
The first record ever written prints one line on standard error naming the file and the config that turns it off.

## When it cannot be written

By default a record that cannot be appended refuses the run with `safix::access_log_unwritable`, and nothing is decrypted.
A record that is silently skipped is indistinguishable from an access that never happened, which is why refusal is the default.
`on_failure = "warn"` in the user config reveals the value with a warning instead.

## Reasons

`--reason <text>` says why a value is revealed; `SAFIX_REASON` supplies one where the flag is absent.
A reason is one line of printable text of at most 512 bytes, recorded as given.
Three levels decide when one is required: `never`, `agents` and `always`.
The level in force is the stricter of the user's `[reason] require` (default `agents`) and the repository's `flake.safix.requireReason` or `[project] require_reason` in `safix.toml`, so a repository can raise the requirement and never lower it.
`require_reason = false` is accepted and means no strengthening; it does not lower the user's level.
In a coding-agent session `SAFIX_REASON` alone does not satisfy the requirement, because a variable exported once answers for every later run; only the flag does.
A refused request is recorded too, with `safix::reason_required`.

## Who decides

The user config at `$XDG_CONFIG_HOME/safix/config.toml` is the only place that can turn the log off, move it, cap it, make it warn, or lower the reason level.
It must be owned by you or by root, writable by no one else, and outside the repository, so a checked-in file cannot change it; no environment variable can either.
The keys are listed in [Environment variables](../reference/environment.md#user-config).

## What it is not

The log is a record for the cooperative case, not a control.
You own the file and can edit or delete it, and anything running as you can decrypt the ciphertext without safix and leave no record.
Agent detection reads environment variables a caller can unset; `[reason] require = "always"` does not depend on detection.

[Threat model](threat-model.md) places the log among the other surfaces.
