# Design

## Context

After a rotation, a person deploys, checks every machine, updates copies in other stores and then retires the old credential.
Nothing connects these steps, warns before a deadline or reports a scheduled run that failed.

## Decisions

### One command finishes a rotation

`safix rotate --deploy` performs the remaining steps in order and resumes from whichever is open:

1. rotate the credential as today;
2. converge the sync mappings that copy this entry out of safix;
3. deploy to the standalone machines that install it, first one and then the rest;
4. ask every machine that installs it which version it holds;
5. retire the previous credential, if that is allowed.

Derive each step's state from the repository, the stores and the machines.
Do not add a second record of progress that could disagree with them.
A failure stops before the next step, names it and leaves the old credential working where the service allows two.
`--push` additionally pushes the current branch to its upstream, without force; never push otherwise.
The same flags work with `--due`.

### Only evidence allows automatic retirement

Retirement stays a person's decision unless the entry declares `automatic_retirement = { after = "24h" }`.
Then safix may retire only when all of these hold:

- every machine that installs the entry reports the current ciphertext;
- the units declared to restart or reload did so successfully on each of them;
- every mapped store agrees;
- the waiting time has passed since the last of those confirmations.

An unreachable, pending or unknown machine blocks retirement and is named.
Refuse the declaration for an entry that no machine installs, because no evidence could ever exist.
A person who reads the value with `get` or `run` cannot be observed; say so beside the option.
Commit the confirmation with the retirement decision, by machine name and digest, so that the reason can be reviewed.

### Warn early and report failures

A policy takes `warn`, such as `"7d"`, and an entry takes `expires`, a date, for a value somebody else issued.
`check` and `list` report both before the deadline, without failing `check` for a warning.
`rotate --due --json` gains the upcoming entries as an optional field.

A scheduled run that fails, or that leaves work for a person, runs a declared `notify` argument vector.
It receives one JSON document on standard input with names, states and the next command, never a value.
A failing notification is reported and never changes the result of the rotation.
Provide the option in home-manager, in `host setup --rotate` and for the system timer.

### Alpine gets a schedule

`host setup --user --rotate` registers a daily job with the system's own cron daemon under OpenRC.
Setup, status and removal treat it as they treat a systemd timer.

## Evidence required

- Extend the rotation model with machines that confirm late, go back to an older generation, or never answer; retiring too early must fail the model.
- On real machines over SSH, interrupt between any two steps and finish with the same command.
- Roll a machine back after it confirmed and show that retirement is refused.
- Run the schedule and a failing notification on systemd, launchd and OpenRC.
