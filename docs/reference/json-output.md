---
title: "JSON output"
---

## What this page is for

This page lets a program read what safix reports: the documents `--json` prints, the schemas they are validated against, and what each one exposes.
The verbs themselves are in [Command reference](cli.md), and the refusal codes in [Refusal codes](refusals.md).

These invocations print JSON on standard output:

| Invocation | Schema |
| --- | --- |
| `safix check --json` | `check/1` |
| `safix list --json` | `list/1` |
| `safix audit --json` | `audit/1` |
| `safix sync --json` | `sync/1` |
| `safix rotate --due --dry-run --json` | `rotate-due/1` |
| `safix rotate --deploy --json USER NAME` | `rotate-deploy/1` |
| `safix rotate --retire --json USER NAME` | `rotate-retire/1` |
| `safix deploy --json` | `deploy/1` |
| `safix deploy --status --all --json` | `deploy-status/1` |
| `safix host status --json` | `host-status/1` |
| `safix log --json` | `access-log-record/1`, one per line |

Any of them, refused, prints a `refusal/1` document instead.
Every other verb refuses `--json` with `safix::usage` and prints a `refusal/1` document saying so, because a verb that writes or prints a value defines no report.

Three schemas describe files rather than output: `safix migrate` reads a `migration-plan` and writes a `migrate-receipt` at the path the plan names, and `declaration-file` is the shape of `safix.toml`; see [Declaration file](declaration-file.md#editor-schema).

## The stream rule

Standard output carries exactly one JSON object on one line, followed by one newline, and nothing else.
`safix log --json` is the exception: it prints the stored access-log lines byte for byte, one record per line, oldest first, and nothing when no record matches.
Progress lines, prompts, confirmations and what a subprocess says go to standard error or the terminal.
The prose report is not printed beside the document.

The flag may appear anywhere among the verb's own arguments.

## The envelope

Every report opens with three fields.
A `refusal/1` document carries the first two and no `ok`, and an `access-log-record/1` line carries `schema` alone, because it is a stored record rather than a report.

| Field | Meaning |
| --- | --- |
| `schema` | `<name>/<major>`, where `<name>` is the stem of the schema file and `<major>` its major version |
| `safixVersion` | The version of the command that printed the document; informational |
| `ok` | Whether the same invocation without `--json` exits zero |

The exit status does not change under `--json`: a run exits non-zero exactly when it would without the flag, and `ok` is false exactly then.

Documents that depend on the declarations also carry `declaration`, naming the source kind (`flake`, `nix-entry` or `declaration-file`) and its repository-relative path, and `profile`, the selected profile's name.
Each entry of a `list/1` or `check/1` document carries what the selected profile's contract declares for it: `required`, `description`, `variable` and `scopes`, and `prompt`, how a run asks for a missing value, only where the declaration has it ask.
The `askedEachRun` array of a `list/1` document names the entries declared `stored = false`, which nobody holds and `entries` therefore omits; it is absent when there are none.
Under a declaration file these are read from `safix.toml`, and an entry of a profile other than `default` is matched through its placement `<entry>--<profile>`.
Under a flake or a nix entry these are read from `flake.safix.delivery`, which declares the default profile and the scopes; an entry it does not declare, and every entry when it declares nothing, is required, has no description and no scope, and takes the variable its name yields.
A declared `default` is a value, and no document carries it.

## Versions and stable fields

The document major stays the same when a release adds an optional field.
The lists of finding and refusal codes, target names and `outcome` words in `sync` and `audit` reports may grow.
For an unfamiliar outcome, read `fails` rather than guessing whether the mapping succeeded.
Other lists of allowed values, such as the `state` of a rotation in `list`, are closed.
Removing, renaming or retyping a field, changing an existing code's meaning or `fails` value, or extending a closed list requires a new document major.

Check the document major and ignore fields you do not know.
For strict validation, use the schema that shipped with the command that produced the report.
An older schema can reject new optional fields because it sets `additionalProperties` to `false`.

The stable fields are the ones the schema requires: codes, names, keys, paths, outcome words, `fails`, `ok`, and the timestamps.
`message`, `help` and `remedies` are prose for a person, and their wording may change between releases; branch on the code.
`safixVersion` is informational.

## Finding codes

Each finding in a `check/1` document carries `code`, of the form `safix::check::<snake_case>`, and `fails`, the boolean that decides the exit status.
A code keeps naming the same finding across releases; every code is listed under [`check`](cli/drift-and-convergence.md#check).
The finding codes live under their own `safix::check::` namespace and never collide with a refusal code.

A consumer applies the exit rule without knowing any code: the run fails exactly when some finding has `fails` true.
A code a consumer does not recognise is a finding a later release of the same major added; read its `fails` and its `remedies` and carry on.
Eight findings have `fails` false: `safix::check::recipient_roster_tag_matched`, the note that a raw age file's roster matched by tag only; `safix::check::valueless_optional`, an optional entry holding no value; `safix::check::rests_on_fallback`, an entry holding no value that a delivery reads from a mapped store; `safix::check::asked_each_run`, an entry declared `stored = false`; `safix::check::tool_resolved_from_path`, a run under a declaration file that found `sops` or `age` on `PATH` because `SAFIX_SOPS` or `SAFIX_AGE` does not name it; and the three about [recovery keys](#recovery-keys).

`safix::check::stranded_value` names an encrypted file under the storage roots that no placement names.
`file` is relative to the vault root when `inVault` is true and to the declaration root otherwise.
`entries` lists what the file holds a value under: a declared entry's name, or the key as it sits in the file where no declared entry answers to it.
`beyond` lists who can open the file and is outside the current audience of at least one thing it holds, as `named` declared subjects and `orphaned` keys no declared subject holds.
`mints` lists what mints a fresh value for each declared entry the file holds an earlier value of.

`safix::check::storage_root_unwalkable` names a storage root that was not searched because `at`, one of its components, is a symbolic link or a `.git` directory; `root` and `at` are relative to the vault root when `inVault` is true.

`safix::check::generated_orphan` names one generated file no placement names, as `file`, relative to the vault root when `inVault` is true.

## Recovery keys

A repository that declares no recovery key gets none of the fields and findings below.

`recoveryKeys` in a `check/1` document lists every declared key with its `note` and, under `opens`, the `user`, `name` and `file` of each entry it can open.
In an `audit/1` document it lists the keys some entry names, without their notes.
`recoverableBy` on an entry of a `check/1` or `list/1` document lists the keys that entry names, and is absent when it names none.

`safix::check::recovery_key_unused` names a declared key, as `key`, that opens nothing.
`safix::check::recovery_key_pending` names a `file` whose audience holds the recovery `keys` that cannot open it yet, and the `entries` they will be able to read.
`safix::check::recovery_audience_changed` names an entry whose keys changed: `file` is where it is placed now, `oldFile` and `oldKey` where a value of it still sits, and `added` and `removed` the keys that differ between the two.
`written` says whether the new file holds a value already, and `oldFileInUse` whether other entries are still placed in the old one.

## What `present` means

The `entries` of a `check/1` document, like the lines `check --explain` prints, say whether each entry's value is `present` or `valueless`.
`present` is a structural claim: the document holds the key.
It does not say the value decrypts, or that anyone could decrypt it; nothing on the path that builds the account decrypts anything, and it needs no identity.

An entry's `strandedIn` lists the files no placement names that hold an earlier value of it, which `check --explain` prints as "an earlier value stranded in".

## What `lingering_checked` means

In `audit/1` and `sync/1`, `targets.bitwarden.lingering_checked: false` means safix did not check for unmapped items.
The empty `lingering` array is not evidence that none exist.

## What `staged` means

A mapping of a `sync/1` document carries `staged` where the value was written to a version the store has not deployed, which only the `cloudflare-worker` target does.
`outcome` is `updated` for it, as for any written value.
`version` is the version's id, `number` its number, and `deploy` the command that deploys it with everything else the run staged there.

## Rotation

`rotate-due/1` includes `upcoming` when a warning interval has started.
Each warning gives the `user`, `name`, `remainingSeconds` and an `expires` date for externally issued credentials.
For an interval measured from the last rotation, `expires` is null.

In `rotate-retire/1`, `result.current`, `result.stale` and `result.unchecked` describe consumers before the decision.
`outcome` is `retired`, `declined` or `refused`.
Only `retired` exits successfully.
`refusal` carries the refusal code for `refused` and is null otherwise.

In `rotate-deploy/1`, `result.action` says what the command did: `rotate` started a new rotation, `resume` continued an open one and `deliver` installed an existing value without minting another.
`writtenAt` is when the value found at the start was written, or null if there was no timestamp.
`next` gives a manual command and `waitingUntil` gives the earliest time to check for retirement.
Each is null when it does not apply.
If a managed machine needs a rebuild, `waitingForRebuild` lists its name.
For a named rotation, `next` tells you to repeat the command after rebuilding only when retirement is pending.
Otherwise check `safix deploy --status` instead: another named rotation can change the password again.
A scheduled `--due` run can be repeated to resume delivery without rotating a credential before its deadline.

## Deployments

In a `deploy/1` report, `machines` lists the name, SSH address, proposed output paths and status of each target.
A preview marks targets `planned` and sets `needsApproval` if the next deployment will ask you to sign the plan shown in `changes`.
For a transfer, check `status`: `installed`, `unreachable`, `failed`, `notAcknowledged` or `notStarted`.
An automatic selection also lists `skipped` machines and the reason for each exclusion.
The `summary.failed` count includes unreachable machines.
The separate `summary.notAcknowledged` count covers machines where SSH ended without a definite result.
Run `safix host status` on each of those machines before deciding whether to retry.
A failed transfer still prints the report, with `ok` false.
A refusal before transfer prints `refusal/1` instead.

`deploy-status/1` lists the `name` and `status` of each selected machine.
Only an entirely `current` selection sets `ok` to true.
`behind` and `ahead` indicate the direction of the difference; `unhealthy` means a service action failed or is pending.
`unreachable` means SSH failed and `unknown` means the report cannot establish a comparison.
For a machine without a bundle fingerprint, optional `values.status` reports `current`, `waitingForRebuild` with `entries`, or `unknown` with a `reason`.
This comparison covers committed ciphertext and service actions, not the system configuration, and does not change `ok`.

In `host-status/1`, `ok` means the status could be read, not that the last update succeeded.
Check `lastAttempt.result`, `interrupted` and `installation` before relying on an installation.
An absent receipt gives `installation: null`.
`installation.entries` maps stored paths to SHA-256 digests of ciphertext; unsigned version 1 bundles use the digest as the key too.
`installation.evidence` records continuous installation and the service actions for each document.
`installed_at`, `lastAttempt.at` and the times in `fetch.record` count seconds since the Unix epoch.
`fetch.ageSeconds` is null before the first success or when the last success is in the future.
`fetch.record.health` records the last observed state: `healthy`, `failed` or `stale`.
`fetch.clockError` reports a timestamp in the future until the next fetch resets the schedule.
The optional notification command receives `fetch-event/1` with `machine`, `event` (`failure`, `stale` or `recovery`) and the same `fetch` object.
See [Hosts](cli/hosts.md) for recovery instructions.

## The refusal document

A refused invocation carrying `--json` prints one `refusal/1` document on standard output.

| Field | Meaning |
| --- | --- |
| `code` | The stable refusal code, `safix::<name>` |
| `message` | What the refusal says |
| `help` | The way out, where the refusal names one; otherwise `null` |
| `causes` | What caused it, outermost first, each with its own `code` where it is one of safix's refusals, and its `message` |

Standard error carries the same rendering it carries without `--json`, chosen by `SAFIX_ERROR_FORMAT` as always, and the exit status is the refusal's own.

A refusal part-way through `sync` reports the refusal alone: the mappings converged before it are not listed, though their writes and commits stand.

## What a report exposes

A document holds what the prose report already prints: user names, entry names, keys, file paths, recipients, policy names, record timestamps, mapping names, field names and refusal messages.
It never holds a secret value, a public output's contents, a mapped field's contents, or a digest, fingerprint or encoding of any of these.
A declared default is never printed either.

The record timestamps are whole seconds since the epoch, read from the plaintext record safix keeps beside each value; they say when a value was written, never what it is.
Anyone who can read the repository can read them already.

## The schemas

Every shape is a hand-written JSON Schema, draft 2020-12, committed as `schema/<name>.schema.json` with `$id` `https://safix.invalid/schema/<name>.schema.json`.
The `.invalid` host is deliberate: the identifier names the schema and resolves nowhere.

`safix schema` lists the names, one per line, and `safix schema <name>` prints that file byte for byte.
It reads nothing outside the binary, so it needs no repository, no `nix` and no identity:

```console
$ safix schema check > check.schema.json
$ safix check --json > report.json
$ check-jsonschema --schemafile check.schema.json report.json
```

The two migration files, `migration-plan` and `migrate-receipt`, are published the same way.
They keep their own `version` field rather than `schema`; see [Migration plan schema](migration-plan.md).
`declaration-file` describes `safix.toml` read as JSON, for an editor; see [Declaration file](declaration-file.md#editor-schema).

`schema/secretspec-provider.openrpc.json` is an OpenRPC description of the methods the `safix provider` endpoint answers on secretspec's provider protocol.
`safix schema` does not print it; it is read from the repository.

A flake check validates every committed schema against the metaschema, and every document the test suite emits against the schema it names, so a document the command prints and the schema it is published under cannot drift apart unnoticed.
