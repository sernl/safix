---
title: "After removing access"
---

## Remove a person

Have a remaining reader do this in a clean checkout with the keys to open the affected files.
Here alice takes over bob's entries and any machines or services he owns:

```console
$ safix removeuser bob --successor alice
```

Review the declarations, the transfers and the list of values to replace before confirming.
Use `--dry-run` to see the plan without publishing it.
Use `--discard-entries` instead of `--successor` only if you intend to delete bob's own entries and no ownership needs transferring.
A signed project also asks a remaining unrestricted signer to approve the new roster and rules.

The command commits the declarations, policy, newly encrypted files and replacement list together.
If you use a separate vault, publish its commit before publishing the declaration repository.
If interrupted, retry in the same checkout so safix can recover the interrupted writes.
Revoke bob's access to Git hosting, machines and other services separately.
Check machines bob owned or used, copies in other stores and who holds any shared recovery keys.
Earlier commits still open with bob's key, and bob may have copied any value in a file he could read.

## Finish the replacements

```console
$ safix rotate --exposed
```

This runs the generators and lists the remaining commands.
For example, if it lists `safix set alice deploy-key`, replace the key at its source and enter the new value at that prompt.
For a service that accepts two credentials, deploy the new one and verify every client before running the listed `rotate --retire` command.
See [Rotating secrets](rotating-secrets.md) and [Templates and services](templates-and-services.md).

Run `safix check` again.
Each `safix::check::exposed` finding names a replacement still outstanding, even if the file already has the correct readers.
If a credential was permanently revoked elsewhere, you can record that decision instead of creating a replacement:

```console
$ safix rotate --accept-exposure alice deploy-key --reason 'Key revoked at the service'
```

The reason goes into Git history.
Never include a secret in it.

## If only one permission changed

Use `safix group remove oncall bob` to remove just a group membership.
Then run `safix fix`, review and commit the changes, including `.safix/exposures.json`, and finish the replacements above.
For a hand-edited grant, also check for stranded files.
`fix` does not move a stranded value to a new audience or remove the old file.
Replace every entry it held before removing the file named by `safix check`.

See [Custody](../concepts/custody.md) for why a new encryption key is not a new value.
