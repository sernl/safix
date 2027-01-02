---
title: "After removing access"
---

For a standalone installation use `git` (`git-core` on Fedora), `age` and `sops`.
`age` supplies both `age` and `age-keygen`.
On Debian and Fedora install the verified upstream SOPS release if `sops` is not packaged for your version.
On Alpine use the community repository for `sops`.
For a signed project install `openssh-client` on Debian, `openssh-clients` on Fedora, `openssh-keygen` on Alpine or `openssh` with Homebrew.
A flake project also needs Nix with flakes enabled.
The Nix package supplies the command's tools.

## Remove a person

Have a remaining reader do this in a clean checkout with the keys to open the affected files.
Here alice takes over bob's entries and any machines or services he owns:

```console
$ safix removeuser bob --successor alice
```

If your decryption identity matches bob's, or safix cannot tell without asking a device, it asks separately whether to risk losing access.
Do not proceed unless another reader can finish the work.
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

The exposure list is not signed.
Group changes and repairs can write it separately from declaration approval, and replacing a value updates a stamp rather than the list.
Someone who can push could hide an outstanding replacement.
In a signed project the text from `safix check` gives the last change to the list and counts open and accepted exposures.
It shows the last acceptance still on record and flags a still-declared open entry dropped in the latest edit.
Compare those commits with the removal and replacement history.
Git authors are claims, not proof.

## If someone only changed keys

Run `safix fix` after editing the declaration, before replacing the old `.sops.yaml`.
When the same reader keeps access, safix asks once at a terminal whether an old key might have been lost or copied.
Unattended runs report the change without opening exposures for those replacements.
If an old key might be compromised, use `safix fix --record-key-loss` for that first repair.
This also applies to machine and recovery keys.
A key safix cannot attribute to a continuing reader counts as a lost reader.

Keep `.safix/exposures.json` in Git even after all replacements are complete.
If it disappears, restore it from the last commit that had it.
In a shallow checkout without the file, run `git fetch --unshallow` before relying on the report.

## If only one permission changed

Use `safix group remove oncall bob` to remove just a group membership.
Then run `safix fix`, review and commit the changes, including `.safix/exposures.json`, and finish the replacements above.
For a hand-edited grant, also check for stranded files.
`fix` does not move a stranded value to a new audience or remove the old file.
Replace every entry it held before removing the file named by `safix check`.

See [Custody](../concepts/custody.md) for why a new encryption key is not a new value.
