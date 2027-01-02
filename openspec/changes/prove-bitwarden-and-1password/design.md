# Design

## Context

`bitwarden` runs with the real client against Vaultwarden, never against Bitwarden's own server.
Authenticated 1Password operations have only run against an imitation; the real client has answered help and signed-out probes.
Both are therefore marked experimental.

## Decisions

### The same standard as the other supported stores

Run both targets through the shared cases of `prove-supported-stores`, and add what is particular to them:

- Bitwarden: personal and organization items, collections, folders, two-step login, a locked vault, an expired session and a change made in another client since the last refresh.
- 1Password: several vaults, a service account, the signed-in desktop app, an item changed since it was read, archived items, Connect, and the request limits.

List each vault once per run and use its item and vault IDs for reads and edits.
Check remaining daily and hourly requests before testing and report daily usage before and after.
Reserve enough for cleanup and allow the owner to run only cleanup after a reset.
Report a reached limit, point to the client's reset time and audit before retrying an unconfirmed write.
Read-back and revision checks are not a distributed transaction.

### Existing Logins

1Password warns that JSON edits can remove passkeys, even if the JSON includes every member the client returned.
Mark new Logins with a custom field so that tags remain user data.
Refuse an edit of an unmarked Login before either side changes unless that mapping accepts the risk.
This includes two-way imports that write agreement back to the item.

### Prove it against the real service

Keep the offline checks for every push: the real `bw` against Vaultwarden, and for 1Password an imitation corrected from recorded answers of the real `op`.
Add one workflow that runs the cases against Bitwarden's cloud and 1Password.
It starts only by hand on `main` or `release-*`, with matching branch-only rules on the protected GitHub environment.
The owner reviews the exact commit and service before granting a disposable runner access.
Only the protected unlock step receives the disposable Bitwarden password in its environment and pipes it to the client.
This exception does not apply to safix.
Pull requests and other branches cannot reach it.

Use accounts that exist only for testing: a Bitwarden account, and a 1Password service account limited to one test vault.
Create items under a name unique to the run, remove only those, and report leftovers of an interrupted run.
Before the first write, refuse to run if the vault holds anything a test did not create.
In cleanup-only mode, check the entire inventory, delete only the requested run's items by ID and report other test runs without touching them.
Mask every credential and print no item.

Remove the experimental label of a target only after this workflow has passed on the released commit, and record the client version and date.
What cannot be automated, such as approval in the desktop app, becomes a short procedure for a person, with the expected result of each step.

### Make everyday use simple

Explain signing in for one person, for a timer and for CI, without putting a password or token in a file that is not encrypted.
`audit` and `sync` say in plain words whether the client is missing, signed out, locked or on an unsupported version, and name the command that helps.

## Limits

safix never signs in, never creates a vault and never deletes an item.
