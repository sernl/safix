# Design

## Context

`bitwarden` runs with the real client against Vaultwarden, never against Bitwarden's own server.
Authenticated 1Password operations have only run against an imitation; the real client has answered help and signed-out probes.
Both are therefore marked experimental.

## Evidence and open questions

The [Bitwarden CLI guide](https://bitwarden.com/help/cli/) distinguishes login from unlock, documents the session variable and requires a sync for a fresh local copy.
The client reads the [personal API key](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/auth/commands/login.command.ts) independently of the [password file](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/utils.ts) and returns a [base64 session key](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/key-management/commands/unlock.command.ts).
Both [create](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/vault/create.command.ts) and [edit](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/commands/edit.command.ts) read encoded JSON from standard input without a positional payload.
Check the [revision date](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/vault/models/cipher.response.ts) and every [FIDO field](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/libs/common/src/models/export/login.export.ts) across an edit, not just whether the password changed.
The [archive filter](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/apps/cli/src/commands/list.command.ts) can return the active list again on a Free account.
The [search implementation](https://github.com/bitwarden/clients/blob/625c544e50d43e92ac57b0a162b49cd07e67bed5/libs/common/src/vault/services/search.service.ts) strips combining accents and can match a title against other fields.
Refuse empty searches before calling the client.
Vaultwarden cannot settle Bitwarden's hosted login challenges, server limits or retention of passkey data.

The [1Password item reference](https://www.1password.dev/cli/reference/management-commands/item/) warns that a JSON edit can replace a passkey.
With no account, CLI 2.41.1 showed the vault, reveal, archive and piped JSON options in help, refused `whoami` and could not preview a create.
A [recorded vault listing](https://github.com/zcutlip/pyonepassword/blob/5a243867cdd99e2a88c8d5627ee42b9fc182a90c/tests/config/mock-op/responses/item-list-vault-test-data/output) includes URLs and additional information but no item fields or passwords.
Check for field payloads again during service cleanup without printing the response.
Only a service run can confirm the actual item and vault IDs, field and version round trips, error text, delete permissions and [request charges](https://www.1password.dev/service-accounts/use-with-1password-cli/).
The [rate limits](https://www.1password.dev/service-accounts/rate-limits/) apply to service accounts, not a measured desktop session.
Check desktop approval, archived items, a real passkey and Connect separately with disposable data.
The procedures are in [Contributing](../../../CONTRIBUTING.md#testing-bitwarden-and-1password-before-a-release).

## Decisions

### The same standard as the other supported stores

Run both targets through the shared cases of `prove-supported-stores`, and add what is particular to them:

- Bitwarden: personal and organization items, collections, folders, two-step login, a locked vault, an expired session and a change made in another client since the last refresh.
- 1Password: several vaults, a service account, the signed-in desktop app, an item changed since it was read, archived items, Connect, and the request limits.

Search Bitwarden by selected item name, then check the exact folder and name.
Never inventory unmapped items in safix: a list returns full items, including passwords.
The separate test workflow must inspect the entire disposable account to refuse foreign items.
For 1Password, list each mapped vault once per run and use its item and vault IDs for reads and edits.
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
