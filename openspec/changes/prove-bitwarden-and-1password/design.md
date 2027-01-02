# Design

## Context

`bitwarden` runs with the real client against Vaultwarden, never against Bitwarden's own server.
`1password` has only run against an imitation of `op`, written from its published reference.
Both are therefore marked experimental.

## Decisions

### The same standard as the other supported stores

Run both targets through the shared cases of `prove-supported-stores`, and add what is particular to them:

- Bitwarden: personal and organization items, collections, folders, two-step login, a locked vault, an expired session and a change made in another client since the last refresh.
- 1Password: several vaults, a service account, the signed-in desktop app, an item changed since it was read, archived items, Connect, and the request limits.

Count the requests each run makes and keep them low, because service accounts have hourly and daily limits.
Report a reached limit as such, name when to retry, and leave nothing half-written.

### Prove it against the real service

Keep the offline checks for every push: the real `bw` against Vaultwarden, and for 1Password an imitation corrected from recorded answers of the real `op`.
Add one workflow that runs the cases against Bitwarden's cloud and 1Password.
It starts only by hand or before a release, on `main` and release branches, from a protected GitHub environment that holds the test credentials.
Pull requests and other branches cannot reach it.

Use accounts that exist only for testing: a Bitwarden account, and a 1Password service account limited to one test vault.
Create items under a name unique to the run, remove only those, and report leftovers of an interrupted run.
Before the first write, refuse to run if the vault holds anything a test did not create.
Mask every credential and print no item.

Remove the experimental label of a target only after this workflow has passed on the released commit, and record the client version and date.
What cannot be automated, such as approval in the desktop app, becomes a short procedure for a person, with the expected result of each step.

### Make everyday use simple

Explain signing in for one person, for a timer and for CI, without putting a password or token in a file that is not encrypted.
`audit` and `sync` say in plain words whether the client is missing, signed out, locked or on an unsupported version, and name the command that helps.

## Limits

safix never signs in, never creates a vault and never deletes an item.
