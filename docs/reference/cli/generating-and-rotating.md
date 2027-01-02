---
title: "Commands: generating and rotating values"
---

This page describes `generate`, `rotate` and `rotation`.
What every subcommand shares is in [Command reference](../cli.md); declaring a generator is in [Generators](../../guides/generators.md) and [Typed generators](../declarations.md#typed-generators).

## generate

```text
safix generate [--regenerate] [--yes] [--allow-disk-staging] [<user>] [<name>]
safix generate --tag <tag>... [--regenerate] [--yes] [--allow-disk-staging] [<user>]
```

Runs the person's generators, in the dependency order the declarations compute, for every declared value that has none yet.

With no `<name>`, every generator with something to mint runs.
Naming a value runs the one generator that writes it; naming either output of a multi-output generator runs that generator, and both outputs land in one commit.
A single argument naming a declared person selects that person.
`--tag <tag>` runs every generator of the person carrying the tag, in the same order; given more than once it selects those carrying any of them.
A tag none of the person's generators carries is refused with `safix::unknown_tag`, and a tag with a `<name>` is a usage error.

`--regenerate` re-runs over values that already exist.
Over a named generator it also re-runs, transitively, every generator that reads what it writes, because a value derived from a replaced value is otherwise left behind.
The set is listed and confirmed before anything runs, because each re-run commits as it goes and declining afterwards takes nothing back out of history; `--yes` answers in advance.
With `--tag`, the set is every tagged generator and everything derived from one, confirmed once.
A generator of another person that reads a replaced value, through a grant or as `<owner>/<name>`, is listed after the run with `safix generate --regenerate <person> <entry>` and is not run, because its writes are its owner's.

A typed generator mints in the `safix` process or through the tool its type names (`age-keygen`, `ssh-keygen`, `gpg`, `openssl`), except `command` and `x509_identity`.
A script generator, a validation, and a `command` or `x509_identity` generator run inside a [sandbox](../../guides/generators.md#the-sandbox): bubblewrap on Linux and `sandbox-exec` on macOS.
The built-in resolver uses system tools and denies network access unless the generator declares `network = true`.
A `pkcs12_keystore` or `reencoded_private_key` generator runs `openssl` inside the same sandbox, started without nix.
There is no option that runs one outside the sandbox.

A sandboxed script writes each declared output to `$out/<name>`, reads answered prompts at `$prompts/<name>`, a declared dependency's plaintext at `$in/<generator>/<name>` and another person's public output at `$in/<owner>/<generator>/<name>`.
Every declared output must exist when the script exits; otherwise nothing is written.
Bytes are stored exactly as written.

The staging directory is mode `0700` on a filesystem verified to be memory-backed, and is overwritten and removed however the run ends.
For the length of the run it holds plaintext readable by every process running as you, and overwriting a page does not reach a copy already written to swap or to a hibernation image.
Where no memory-backed filesystem exists the run refuses, and `--allow-disk-staging` accepts a disk-backed one, where the plaintext reaches a disk.

### Options

```text
--regenerate          re-run over values that already exist, and their dependents
--yes                 answer the cascade confirmation in advance
--allow-disk-staging  accept a disk-backed staging filesystem
--tag <tag>           run the generators carrying the tag; repeatable
```

### What it writes

For each generator that runs, one commit holding the ciphertext files of its secret outputs, its public outputs in the clear under the plaintext-output root (`public/safix` by default), and, under the generator-records root (`state/safix/definitions` by default), a digest of the generator's definition and a `.stamps` record dating each value.
`check` reads the digest to report a value minted under a definition that has since changed.
Each existing SOPS file a generator writes into gets a new data key with its first new value, so every value in that file gets new ciphertext; see [`set`](writing-values.md#set) for why.
`rotate` writes what `generate` writes, so the same holds for every rotation.

### Exit status

0 once every generator that ran has committed, and when there was nothing to mint.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_generator` | The named entry has no generator, or another person granted it and their generator mints it; the message then names their `safix generate <owner> <name>` |
| `safix::unknown_tag` | `--tag` named a tag none of the person's generators carries |
| `safix::generator_cycle` | The run order holds a cycle |
| `safix::dependency_has_no_value` | A declared dependency holds no value yet |
| `safix::cascade_declined` | The cascade confirmation was declined |
| `safix::generator_command_unavailable` | A command needed by a native fragment is missing from `PATH`, outside system program directories or unsuitable for the type |
| `safix::generate_needs_nixpkgs` | A fragment uses a plain Nix `--entry` with neither `--nixpkgs` nor `SAFIX_NIXPKGS` set |
| `safix::sandbox_unavailable`, `safix::sandbox_unsupported` | The sandbox backend is missing, or the platform has none |
| `safix::no_value_for_prompt`, `safix::prompt_unanswered` | A prompt was left unanswered |
| `safix::generator_failed`, `safix::generator_output_missing`, `safix::generator_produced_nothing`, `safix::validation_rejected` | The script failed, left an output unwritten or empty, or its validation rejected the value; nothing was written |
| `safix::randomness_unavailable`, `safix::generator_tool_failed`, `safix::typed_generator_mismatch` | A typed generator's random source or tool failed, or its halves did not match; nothing was written |
| `safix::generator_source_refused`, `safix::pkcs12_not_imported` | An entry a `pkcs12_keystore` or `reencoded_private_key` generator reads is not what its option takes, or holds a PKCS#12 file; nothing was written |
| `safix::staging_not_memory_backed`, `safix::staging_unusable` | No memory-backed filesystem is available, or the staging path is unusable |

## rotate

```text
safix rotate [--yes] [--allow-disk-staging] [--deploy [--push] [--json]] [<user>] <name>
safix rotate --retire [--offline] [--yes] [--json] [<user>] <name>
safix rotate --abandon [<user>] <name>
safix rotate --due [--yes] [--allow-disk-staging] [--deploy [--push]] [--notify JSON] [<user>]
safix rotate --due --dry-run [--json] [<user>]
safix rotate --exposed [--yes] [--allow-disk-staging]
safix rotate --accept-exposure [<user>] <name> --reason <text>
```

Mints a new value because the one there is too old.
The named form rotates one entry now; `--due` rotates every entry past the deadline its rotation policy sets, for one person or for all.
With [service rotation](../../guides/rotating-secrets.md#change-a-password-at-the-service), `--due` also resumes unfinished work.
The candidate is committed under encryption before changing the service and promoted only after verification.
With one password, clients cannot reconnect until deployment.
`--due` reports a single password for manual rotation unless `service.unattended` is true.
With two, deploy and check every client before `--retire` invalidates the previous credential.
Manual retirement lists machines with the current ciphertext and completed actions, machines still using an older installation or awaiting a restart, and consumers it could not check.
It reads status over SSH in parallel for up to five seconds in total, after validating deployment policy.
Use `--offline` to skip these connections.
Check personal installations, outgoing copies and retained boot choices yourself.
On a terminal the question defaults to no; `--yes` skips it.
Non-interactive calls still continue without a question, even when no machine answers.
A timer without `--deploy` can finish a manual retirement decision but cannot authorize one.
`--abandon` removes a pending candidate only when verification confirms that just the old credential works.

`--exposed` runs generators for values that lost a reader, regardless of deadline, and lists the commands for manual replacements and unfinished service changes.
A service credential stays exposed until the old credential is retired.
`--accept-exposure` records an exception without replacing a value.
Its required single-line reason is public in the repository history.

The value travels the path `generate` writes one on: the same sandbox, the same per-generator commit and the same records.
Every generator reading a rotated value re-runs in the plan's order, and `--due` merges the cascades of everything due into one ordered set, announced and confirmed before the first commit; `--yes` answers in advance.

A value no generator declares is not minted.
The named form refuses and names `safix set`; `--due` lists every due typed entry with the `safix set` each needs, and exits 0.
A value a person was granted is rotated in its owner's run; narrowed to the person it was granted to, `--due` lists it with the owner's `safix generate --regenerate <owner> <name>` and mints nothing.
Nothing due is reported and exits 0.

`--due --dry-run` lists the entries past their deadline, the generators a rotation would run for each person in the order it would run them, and the typed entries with the `safix set` each needs.
It mints, stages and commits nothing, and needs no identity.

With `--json`, the optional `upcoming` array reports `user`, `name`, `remainingSeconds` and `expires` (null for a policy warning).
An issuer date and a policy deadline produce separate reports.
Expiry asks for manual renewal and never triggers generation by itself.

[Finish deployment](../../guides/rotating-secrets.md#finish-deployment) with `--deploy`.
On a named request, `--json` reports `rotate-deploy/1` with `result.action` (`rotate`, `resume` or `deliver`), the last write time `writtenAt`, an optional `next` command and `waitingUntil` for a pending retirement.
`waitingForRebuild` lists managed machines that need a rebuild before confirmation.
`--due --deploy` also reconciles previously written, policy-governed values so a retry finishes interrupted delivery.

`--notify '["/home/alice/bin/report-rotation","daily"]'` invokes the executable directly with one JSON document on standard input.
It inherits only `PATH`, `HOME`, `USER`, `LANG` and `XDG_RUNTIME_DIR`, when set.
Safix discards its output and stops waiting after 30 seconds.
The version is `1`, the `state` is `failed` or `manual`, `next` suggests a command and `entries` lists known names, users, states and any individual next commands.
The program receives no values.
An unsuccessful notification is reported but does not change the rotation's exit status.

Rotating mints a new value; it does not revoke the old one from anyone who read it, and the old value stays in git history encrypted to its old audience.
See the revocation rule in [Custody](../../concepts/custody.md).

### Options

```text
--due                 rotate every entry past its deadline
--exposed             replace generated values a former reader could know
--accept-exposure     close one exposure without replacing the value
--reason <text>       explain why this exposure can be accepted
--deploy              check outgoing copies, deploy and confirm installation
--push                with --deploy, push to the configured upstream without force
--notify JSON         with --due, run an argument vector on failure or manual work
--retire              authorize retiring the previous credential for one entry
--offline             with --retire, skip SSH observations
--abandon             discard an unaccepted candidate for one entry
--yes                 answer the cascade or retirement confirmation in advance
--allow-disk-staging  accept a disk-backed staging filesystem
--dry-run             with --due, list what would run and change nothing
--json                print a due preview, named deployment or manual retirement as JSON
```

### What it writes

What `generate` writes, for each generator the rotation runs.
`--accept-exposure` commits the decision in `.safix/exposures.json`.
`--dry-run` writes nothing.

### Exit status

0 once every rotation has committed, when nothing is due, and when typed entries are due and listed.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_generator` | The named entry has no generator, so `safix set` replaces it; or another person granted it, and the message names their command |
| `safix::usage` | Incompatible options, such as `--push` without `--deploy`, or `--json` without a due preview or named deployment |
| `safix::invalid_notification` | The command is not an array of strings starting with an absolute path |
| `safix::service_rotation` | Delivery or retirement could not be confirmed; correct the reported problem and retry |

The refusals of `generate` apply.

## rotation

```text
safix rotation set <user> <name> <policy>
safix rotation unset <user> <name>
```

Inserts, replaces or removes `rotation` on the profile entry in TOML or in `safix/users/<user>.nix`.

A policy is declared once as `every` under `[rotation.<policy>]` or as `flake.safix.rotation.<policy>.every`, a positive whole number of hours, days or weeks written `<n>h`, `<n>d` or `<n>w`.
An entry naming it is due that interval after its last recorded write, and an entry with a policy and no recorded write is due at once.

It writes no value, encrypts nothing and re-wraps nothing; a deadline places no key in any audience.
It edits the entry's own block, or writes beside a dotted declaration of one of its fields.
A declaration that lives elsewhere, or is computed rather than written, is edited by hand.

Where an organization manages the person, only that organization's managers may run it, judged against the identity the resulting commit will carry.
That check binds the cooperative path and is not authorization: anyone who can commit can edit the declaration by hand.

Select the profile that declares the entry with `--profile`; for an inherited entry, edit the declaring profile or add an explicit override.

### Options

None.

### What it writes

The TOML file declaring the entry and any resulting change to `.sops.yaml`, or `safix/users/<user>.nix`, in one commit.

### Exit status

0 once the commit is made.

### Refusals

| Code | When |
| --- | --- |
| `safix::unknown_rotation_policy` | The policy is not declared |
| `safix::no_entry_declaration` | The entry is not declared in that file in a shape this can edit |
| `safix::unparsable` | The edited file would not parse; nothing was staged |
| `safix::actor_undeclared`, `safix::scaffold_out_of_scope` | A delegation covers the person and the commit identity is not one of its managers |
