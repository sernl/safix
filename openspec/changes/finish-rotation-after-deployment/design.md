# Design

## Context

After a rotation, a person deploys, checks every machine, updates copies in other stores and then retires the old credential.
Nothing connects these steps, warns before a deadline or reports a scheduled run that failed.

## Decisions

### One command finishes a rotation

`safix rotate --deploy` performs the remaining steps in order and resumes from whichever is open:

1. rotate the credential as today;
2. converge the sync mappings that copy this entry out of safix;
3. deploy to standalone machines and managed machines that accept updates, first one and then the rest;
4. ask every machine that installs it which version it holds;
5. retire the previous credential, if that is allowed.
If a managed system does not accept updates, report that it needs a rebuild and resume after the operator has activated it.

Derive each step's state from the repository, the stores and the machines.
Do not add a second record of progress that could disagree with them.
A failure stops before the next step, names it and leaves the old credential working where the service allows two.
Batch outbound installations after screening all copies.
Observe each affected machine once, in parallel up to four at a time.
Recheck machines that received a deployment and recheck again immediately before retirement.
A machine failure blocks only credentials it installs; report all failures.
`--push` additionally pushes the current branch to its upstream, without force; never push otherwise.
The same flags work with `--due`.

`Named.tla` checks that an interrupted delivery cannot start a second change.
An open service change resumes first.
Without one, a missing or unconfirmed installation or a store that disagrees means deliver the existing value without minting.
Name its write time, offer a choice on a terminal and report the distinction in JSON.
Once everything agrees, even after losing the final success message, a named request asks to start another rotation.
Use plain `rotate USER NAME` to force a new value when delivery is blocked.
Use `--due --deploy` for retries in scripts: it reconciles governed entries even after the stamp advances, but never starts a fresh change before the deadline.

### Only evidence allows automatic retirement

Retirement stays a person's decision unless the entry declares `automatic_retirement = { after = "24h", machine_stores_only = true }`.
That assertion excludes personal stores and manual readers.
Refuse it for known personal installations.
Where no restart or reload is requested, require `readers_reopen_file = true` instead of guessing what clients do.
Then safix may retire only when all of these hold:

- every machine that installs the entry reports the current ciphertext;
- the units declared to restart or reload did so successfully on each of them;
- every mapped store agrees;
- the waiting time has passed since the last of those confirmations.

Use the earlier of the operator’s clock at the start and at the decision to judge elapsed time.
If it predates the confirmation, begin the delay again.
The delay is a courtesy, not evidence that a client switched.

An unreachable, pending or unknown machine blocks retirement and is named.
Refuse the declaration for an entry that no machine installs, because no evidence could ever exist.
A person who reads the value with `get` or `run` cannot be observed; say so beside the option.
Commit the confirmation with the retirement decision, by machine name and digest, so that the reason can be reviewed.

The archived rotation model reaches `retained` with two working credentials.
`Rollout.tla` starts there, with one copy, two machines and one checkout lock.
Either machine can answer late, remain unreachable or roll back.
The checkout records a confirmation only after the last required action succeeds.
Only a break in continuous installation of the document or its unit results invalidates the wait.
An outage blocks retirement without discarding the last confirmation.
Unrelated updates preserve it, but a reboot that loses evidence restarts the wait.
A successful startup can preserve a standalone installation, but a skipped, failed or interrupted startup cannot.
The model keeps a distinct state for the old receipt until a repair and tests the mistake of trusting that receipt.
Other faulty variants ignore personal stores or compare digests alone.
After waiting, read the stores and machines again, including on a retry after committing authorization.
A crash drops observations but not the confirmation or service state.
If only the new credential works after authorization, finish the existing transaction instead of revoking again.
The model checks progress only when failures cease and the operator keeps retrying.
As with manual retirement, an operator must exclude concurrent rollbacks and store edits from the final observations through revocation.
There is no distributed lock over the service, SSH machines and external stores.

### Warn early and report failures

A policy takes `warn`, such as `"7d"`, and an entry takes `expires`, a date, for a value somebody else issued.
`check` and `list` report both before the deadline, without failing `check` for a warning.
`rotate --due --dry-run --json` gains the upcoming entries as an optional field.

A scheduled run that fails, or that leaves work for a person, runs a declared `notify` argument vector.
It receives one JSON document on standard input with names, states and the next command, never a value.
A failing notification is reported and never changes the result of the rotation.
The argument vector comes from home-manager, `host setup --user --rotate` or the caller's `rotate --due --notify` command, never from a fetched declaration.
Use the same account job in home-manager, NixOS and nix-darwin.
Run as the person who owns the checkout and the identity, never as root.

### Alpine gets a schedule

`host setup --user --rotate` registers a daily job with the system's own cron daemon under OpenRC.
Setup, status and removal treat it as they treat a systemd timer.

## Evidence required

- Extend the rotation model with machines that confirm late, go back to an older generation, or never answer; retiring too early must fail the model.
- On real machines over SSH, interrupt between any two steps and finish with the same command.
- Roll a machine back after it confirmed and show that retirement is refused.
- Run the schedule and a failing notification on systemd, launchd and OpenRC.
