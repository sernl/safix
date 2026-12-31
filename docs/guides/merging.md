---
title: "Merging encrypted files"
---

## Resolve a conflict in a safix.toml project

Start in a repository like the one in [Your first secret without Nix](../tutorials/first-secret-without-nix.md), with `safix`, `sops`, `age` and `git` on `PATH`.
Suppose one branch changed `api_token` and another changed `database_url` in Alice's `secrets.yaml`.
Git can report a conflict on every line because each write can replace the encryption key for the document.

```sh
git merge incoming
git status
```

Review **all** changes to `safix.toml`, including ones Git merged cleanly.
If it conflicts, resolve and stage that file first: it decides who receives the result.
The same rule applies to files it reads through `extends`, but not to an unrelated file like `Cargo.toml`.
In a Nix project do the same for the Nix declarations and lock file.
Safix lists conflicting `.nix`, `.toml` and `flake.lock` files because a flake can read any of them.
Do not edit or stage the conflicting encrypted file, even if it has no conflict markers.

```sh
safix merge
git diff --cached --stat
git status
```

Safix reads the common ancestor and both sides from Git's index, not the working file.
You need identities that can open each version and the result.
It combines these two edits, encrypts the result with a fresh data key for the declared audience, reads it back, verifies the values and stages it.
It will not restore a recipient that either SOPS file removed from the base: if the declarations still include that recipient, correct them first.
When a key in the declarations was not a recipient of the current SOPS document, safix prints the key and its declared holders before encrypting.
Check each key independently before confirming, even if Git merged the declarations cleanly.
Without a terminal, review the refusal and run again with `--accept-recipients` only if you approve every addition.
This flag cannot override a removal.
Review remaining conflicts and the staged changes before running `git merge --continue`.
Safix does not commit or continue for you.

During a merge, safix, sops and age hold decrypted values in memory and write them to no file.
As with any command that decrypts, the operating system can [page that memory out](../concepts/threat-model.md#hibernation-and-copies-of-memory).

## Merge a vault

Run safix in the **declaration repository**, not inside the vault.
With `[vault]` and `root = "vault"` in `safix.toml`, the same commands work for a nested clone and a submodule, without Nix or `SAFIX_VAULT_ROOT`.
For a separate Nix vault, point `SAFIX_VAULT_ROOT` at the vault checkout.

If Git stopped on a conflict inside the vault, run `safix merge` from the declaration repository.
Inspect `git -C vault status` and continue the operation in the vault.
For a nested clone, the declaration repository records no vault commit.

With a submodule, two branches that both wrote secrets can conflict on the **pointer** to the vault commit instead of the encrypted file.
Start with a clean vault at the current side's commit.
If the incoming commit is missing, safix gives you a `git -C vault fetch origin <commit>` command and leaves both checkouts alone.
Fetch it and retry.

For an outer `git merge`, the sequence is:

```sh
safix merge
git -C vault status
git -C vault diff --cached --stat
git -C vault merge --continue
git add -- vault
git status
git merge --continue
```

Safix starts a Git merge in the vault without committing, even if Git can combine the files without help.
If safix asks for a choice, rerun it with the answer before continuing.
Resolve any other conflicts in each checkout before continuing there.
While the pointer is unmerged, `safix check` tells you whether to finish the vault merge or stage the new pointer.
Publish the vault commit before publishing a declaration commit that names it.
To abandon an unfinished merge, abort the merge in the vault as well as the outer operation.

## Choose between two edits

Identical edits need no choice, including when both sides added the file.
Two different edits to one entry, or a deletion against an edit, require a choice.
On a terminal the prompt identifies the commits and shows available update times.
Type `o` or `t` to keep one side, `s` to display the disputed bytes on that terminal or `q` to leave the choice unanswered.
Do not use `s` on a recorded terminal.

Without a terminal, safix lists unanswered entries without staging the result.
For example, to keep the current token and the incoming URL when both are disputed:

```sh
safix merge --ours api_token --theirs database_url
```

Repeat either flag for more entries, using `alice/api_token` if the same name belongs to several people.
A named choice overrides even a one-sided edit, so it can discard an edit or restore a deleted value.
Use `--ours-all` or `--theirs-all` for all disputed entries while preserving independent edits.
Git's stage numbers do not change during rebase, but **ours is then the checkout being rebased onto**, not the commit you wrote.

| Operation | Ours, stage 2 | Theirs, stage 3 | After reviewing |
| --- | --- | --- | --- |
| Merge | Current checkout | Incoming commit | `git merge --continue` |
| Rebase | New base plus replayed commits | Commit being replayed | `git rebase --continue` |
| Cherry-pick | Current checkout | Picked commit | `git cherry-pick --continue` |
| Revert | Current checkout | Parent of the reverted commit | `git revert --continue` |
| Stash pop | Local side | Stashed changes | `git status`, then check the retained stash before dropping it |

A generator's outputs take one side together, including a public key stored separately.
Conflicting timestamps and definition records follow the chosen side, not the newest timestamp.
If the driver already merged the document, safix compares each affected staged value with the two committed versions.
When both match, it keeps the current side's conflicting record.
Safix rebuilds a conflicting `.sops.yaml` from the declarations rather than combining creation rules.

## Install the optional driver

In a trusted checkout, before the next merge:

```sh
safix merge --setup
git add -- .gitattributes
git diff --cached -- .gitattributes
git config --local --get merge.safix.driver
```

Review and commit `.gitattributes` to share the patterns.
For a signed project the driver leaves conflicts for `safix merge`: Git cannot approve or sign the result for you.
Every clone must run setup separately: the `safix merge --driver %O %A %B %P` command and the file layouts live only in the storage repository's local Git configuration.
For a vault, run setup from the declaration repository but review and commit `.gitattributes` in the vault and inspect the driver with `git -C vault config --local --get merge.safix.driver`.
Keep `safix` on `PATH` and repeat setup after changing placements or generators.
An attribute naming an unconfigured driver does **not** force a conflict: Git can use its ordinary text merge and report success.

The driver ignores working declarations and creation rules, even if Git has already updated them.
It uses only the current file's recipients, and only if the incoming set matches exactly.
A disputed edit, changed audience, missing identity, declined PIN or unverifiable result leaves a Git conflict for `safix merge`.
The driver also leaves multi-output generators and raw age files to the explicit command.
An age header need not identify its recipients, and an `.audience` record contains digests, not the list needed to encrypt the result.
Git can take one side without calling any driver when only that side changed.
Review recipient changes even after a successful merge.

## Formats and recovery

The command follows declared keys, including nested paths, in SOPS YAML, JSON, dotenv and INI files.
Whole-file values, including SOPS binary and raw age, are indivisible.
For raw age, `safix merge` names the declared recipients and compares each side's audience record with that side's ciphertext and the current declarations.
It reports the same audience, a different audience or no usable record, but a digest cannot tell you which recipient changed.
Review removals in the declarations themselves: only those declarations decide who can read the new file.
Safix regenerates the record if either side had one and leaves it absent otherwise.
Safix also merges keys no longer declared in a governed file.
An unopposed deletion removes the key, while a deletion against an edit requires a choice by stored key or by the displayed file path and key.
`safix check` can still report a retained key as unclaimed.
Safix refuses unsupported recipient groups and document shapes it cannot round-trip safely.

`safix check` can see unmerged index stages and public metadata, but it does not decrypt or verify a SOPS message authentication code (MAC).
A clean text merge can leave readable metadata and an invalid MAC.
When in doubt, authenticate a document by reading an entry without printing it:

```sh
safix get alice api_token > /dev/null
```

If authentication fails, verify the identity and inspect Git history before making further writes.
With no unmerged stages, `safix merge` cannot reconstruct the original sides.
Preserve your work and repeat the merge from the original commits in a clean checkout with the driver installed.
Never bypass the MAC check.
