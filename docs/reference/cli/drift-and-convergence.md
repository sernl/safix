---
title: "Commands: drift and convergence"
---

`check` reports drift, `fix` converges policy and ciphertext, `merge` resolves Git conflicts by entry and `prune` removes generated files no declaration names.
What every subcommand shares is in [Command reference](../cli.md).

## check

```text
safix check [--json | --explain] [<user>]
```

Reports drift and changes nothing.
Each finding prints the command that resolves it, and carries one of these codes in a `check/1` document:

| Code | What it reports |
| --- | --- |
| `safix::check::policy_missing` | No committed `.sops.yaml`, so no creation rule covers any file |
| `safix::check::policy_differs` | The committed `.sops.yaml` is not the one the declarations imply |
| `safix::check::ungovernable_extra` | A file named in `extraGovernedFiles` that no rule's directory covers |
| `safix::check::recipient_drift` | A governed SOPS file's recipients differ from the audience declared for it; `fix` re-wraps it and gives it a new data key when a recipient leaves |
| `safix::check::recipient_tag_drift` | A raw age file's SSH stanzas differ, by the four-byte tag age writes into each, from the SSH recipients its audience declares: a missing, extra or duplicated stanza |
| `safix::check::signature_invalid` | The roster or a covered file failed verification; restore the signed files or [review the change](../../guides/signing.md) before relying on them |
| `safix::check::recipient_roster_unverifiable` | A raw age file has recipients that the stanzas cannot identify and no matching signed audience record to vouch for them |
| `safix::check::recipient_roster_tag_matched` | A note: a raw age file's stanzas are all SSH and match its declared SSH recipients one for one by tag, which a collided tag could also produce |
| `safix::check::age_audience_changed` | A raw age file's audience record names its current bytes and an audience that is no longer declared |
| `safix::check::shared_stray_migration` | A shared name has a copy outside the file its audience reads, and every reader of the copy is still in the audience |
| `safix::check::shared_stray_revocation` | A shared name has a copy someone outside its audience can open |
| `safix::check::valueless_name` | A required declared name has no value, saying whether a generator mints it |
| `safix::check::valueless_optional` | A note: an optional declared name has no value |
| `safix::check::rests_on_fallback` | A note: an entry that declares `fallback` has no value in safix, naming the stores a delivery asks and the `safix sync` that stores it from each; no store is asked, and no profile installs the value |
| `safix::check::valueless_public` | A public output's plaintext file holds nothing; the remedy names the generator that writes it |
| `safix::check::asked_each_run` | A note: an entry declared `stored = false`, which `safix run` asks for each time and nothing stores |
| `safix::check::presence_unsatisfied` | A presence group's members are not present the way its rule asks; an entry declared `stored = false` counts as one that can be supplied |
| `safix::check::unclaimed_value` | A value in a governed file that no declaration claims, or an encrypted copy of a public output, which nothing reads; for a copy it gives the command that removes it |
| `safix::check::stranded_value` | An encrypted file under the storage roots that no placement names, with everyone its metadata names outside the current audience of what it holds |
| `safix::check::storage_root_unwalkable` | A storage root that is, or sits under, a symbolic link or a `.git` directory, and was not searched |
| `safix::check::generated_orphan` | A public output or a generator record under its root that no placement names, which `safix prune` removes |
| `safix::check::definition_drift` | A generated value minted under a generator definition that has changed since |
| `safix::check::derived_value_stale` | A generated value one of whose dependencies was written after it, naming `safix generate --regenerate <user> <entry>` for the dependent entry |
| `safix::check::rotation_upcoming` | A warning: an entry is in its policy's warning window or has a future issuer expiry date |
| `safix::check::expired` | The issuer's date has arrived; replace the value and update `expires` |
| `safix::check::rotation_due` | A value past the deadline its rotation policy sets |
| `safix::check::rotation_pending` | A service change is incomplete and clients may be unable to authenticate; retry `safix rotate <user> <name>` |
| `safix::check::exposed` | A former reader may still know this value; run `safix rotate --exposed` and finish the listed replacements |
| `safix::check::vault_gitignore_missing` | A vault is declared and its `.gitignore` does not cover `.sops-vault-rules.yaml` |
| `safix::check::vault_commit_differs` | The vault submodule is not at the commit recorded by the declaration repository |
| `safix::check::vault_relocation_pending` | A vault is declared and a document, public output or definition record still sits at the declaration root |
| `safix::check::tool_resolved_from_path` | A note: under a declaration file, `sops` or `age` was found on `PATH` because `SAFIX_SOPS` or `SAFIX_AGE` does not name it |
| `safix::check::recovery_key_unused` | A note: a declared recovery key no entry names |
| `safix::check::recovery_key_pending` | A note: a file's audience names a recovery key that cannot open it yet; `fix` widens it |
| `safix::check::recovery_audience_changed` | A note: an entry's recovery keys changed and a value of it is still in the file it left, with the commands that finish the move |
| `safix::check::machine_pending` | A machine is declared pending, so nothing is encrypted to it and its installer refuses; lists the files whose audience names it |
| `safix::check::initrd_identity_missing` | An early entry does not grant the machine's declared boot subject access; add that subject to the entry's audience and run `safix fix` |

The notes do not fail the run.
A report holding notes alone closes with `safix: no drift; the note(s) above qualify that.`

`fix` resolves the policy and the recipients.
The others are decisions: a value is minted or typed, an unclaimed value is declared or deleted, a file no placement names is removed after a new value if its readers are to lose it, a value whose generator changed is regenerated or the edit reverted.

Where recovery keys are declared, the report ends with each one, its note and every entry it opens.

`check` decrypts nothing and needs no identity for any file it examines.
Every question is answered from a document's structure, from a raw age file's header and from the per-value records, so one machine can judge files it cannot open.

`--explain` prints, after the findings, one line per entry: whether its value is `present` or `valueless`, whether a generator mints it, whether its definition drifted, the dependency written after it, the file no placement names that holds an earlier value of it, and its rotation deadline where one has passed.
`present` means the document's structure holds the key, not that the value decrypts.
`--json` prints the findings and the same account as one `check/1` document, every finding with its `safix::check::` code, whether it `fails`, and the commands that resolve it; progress lines go to standard error.
See [JSON output](../json-output.md).

### Options

```text
--json      print the report as one check/1 document
--explain   after the findings, print what each entry resolved to
```

The two are refused together.

### What it writes

Nothing.

### Exit status

1 when at least one finding fails; 0 when there is none, or only notes.
Neither flag changes it.

### Refusals

| Code | When |
| --- | --- |
| `safix::recipients_unreadable` | A governed file's recipients could not be read; a raw age header that is not age v1 arrives as its cause, `safix::age_header_unreadable` |
| `safix::conflict_entries` | A governed file is unmerged in Git's index; run `safix merge` |
| `safix::stanza_unreadable`, `safix::document_unreadable` | A SOPS document or its metadata is malformed |
| `safix::stamp_record_unparsable` | A per-value record is not the one line safix writes |

## fix

```text
safix fix [--yes] [--vault-rollback | --record-key-loss]
```

Regenerates `.sops.yaml` from the declarations, then re-wraps each governed file's data key to the audience that policy declares.
The order matters: re-wrapping first would re-wrap to a policy about to change.
Up to `SAFIX_FIX_CONCURRENCY` files, four by default, are re-wrapped at once.
When a governed file loses a reader, review and commit `.safix/exposures.json` with the changes.
An unsigned raw age audience record cannot identify individual readers, so a changed audience digest can also prompt a replacement.
A replaced key alone does not mean a reader left.
If the same named recipient still has access, `fix` asks once at a terminal whether any replaced key may have been lost or seen.
Without a terminal it reports the changes without marking those values, unless you supply `--record-key-loss`.
This includes recovery keys and machines.
If the old key cannot be attributed, `fix` treats it as a lost reader.
Keep the old `.sops.yaml` until `fix` can compare its key names with the new ones.

The governed set is the union of the files the declarations imply and the ones named in [`flake.safix.extraGovernedFiles`](../declarations.md#flakesafixextragovernedfiles).
A file left out of it is not re-wrapped when an audience changes.

A raw age file names its SSH recipients only by tag and its other recipients not at all, so for those files `--yes` authorizes replacing the roster with the declared audience; decryption verifies the bytes, not the previous roster.
After each raw age re-wrap, `fix` writes the entry's audience record, a digest of the declared audience and the SHA-256 of the new bytes.
A later run leaves a raw age file alone while its record names the declared audience and the file's current bytes, and that skip needs no `--yes`.
An unsigned write by `set`, `edit`, `generate` or `sync` changes the bytes and so costs one re-wrap on the next `fix --yes`.
A raw age file named only in `extraGovernedFiles` has no record and is re-wrapped on every run.

`fix` is not revocation.
A person removed from an audience has already been able to read every value in the file, and re-wrapping the data key does not take that back; revoking means a new value, with `generate --regenerate` or `set`.
See [Custody](../../concepts/custody.md) and [After removing access](../../guides/after-removing-access.md).

`fix` moves no value between files.
An entry whose recovery keys, grants or carriers changed is placed in another file, and holds no value there until one is written; `check` names what was left behind.
Where recovery keys are declared, the run ends by listing what each one opens.

A SOPS file the re-wrap takes a recipient out of is then re-encrypted under a new data key with `sops rotate`, and the run says so for each such file.
sops keeps the data key on a re-wrap, and whoever left can unwrap the old one from an earlier commit with their own identity; the new key keeps a value written into the file later, by safix or by `sops` directly, out of their reach.
Every value in the file then has new ciphertext, so the diff covers the whole file.
A re-wrap that only adds recipients keeps the data key.
Up to 0.6.0 `fix` did not replace the data key; see [the exposure in 0.6.0 and earlier](../../concepts/threat-model.md#the-exposure-in-060-and-earlier).
The header 0.6.1 writes into `.sops.yaml` names `safix set` and `safix rotate` as the way to revoke, and a direct `sops` edit only after `sops rotate --in-place <file>`.
After upgrading, `safix check` reports `safix::check::policy_differs` and exits 1 until `safix fix` rewrites the header; that run changes comment lines of `.sops.yaml` alone, and no recipient or ciphertext.

With a vault declared, `fix` first relocates every readable-layout document, public output and definition record still at the declaration root into its vault destination: decrypted under your identity, re-encrypted under the vault's creation rules, then removed from the declaration root.
A destination already present is left alone, so an interrupted run resumes where it stopped.
It also writes the vault's `.gitignore` entry for `.sops-vault-rules.yaml` where it is missing, and prints the commit order that follows: the vault, then the declaration root with a `Safix-Vault: <short-id>` trailer.
`--vault-rollback` runs the move the other way and skips the re-wrap; run it while the vault is still declared, because the naming key is reached only through the declaration, then remove the declaration and unset `SAFIX_VAULT_ROOT`.
Relocation decrypts each value in the memory of `safix` and `sops`; no plaintext is written to a file.
See [The vault](../../guides/vault.md).

### Options

```text
--yes              answer sops' confirmation, and authorize raw age roster replacement
--vault-rollback   move vault-rooted files back to the declaration root
--record-key-loss  mark values readable with a replaced key for replacement
```

### What it writes

`.sops.yaml`, every governed file whose recipients change, with a new data key for each SOPS file that loses a recipient, and each raw age entry's audience record.
With a vault declared, the relocated files.
Without signing it commits nothing: review `git diff` before committing.
With [signing](../../guides/signing.md), review grants before approval: `--yes` does not approve new access.
`fix` commits the changed files, statements and `.sops.yaml` and reports the commits and any remaining changes.

### Exit status

0 once every file is converged.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_audience_for_file` | A governed file has no declared audience |
| `safix::rewrap_unschedulable` | A re-wrap could not be run |
| `safix::recipients_unreadable` | A governed file's recipients could not be read |
| `safix::vault_relocation_unreadable` | A file did not decrypt during relocation; nothing there changed |
| `safix::vault_relocation_unclaimed` | A document to relocate holds a value no declaration claims; nothing changed |
| `safix::vault_relocation_conflict` | A name to relocate holds another value at its destination; nothing changed |
| `safix::mid_operation`, `safix::conflict_entries`, `safix::uncommitted_changes` | The repository is mid-operation, or a file `fix` would rewrite has unmerged entries or changes of yours |

## merge

```text
safix merge [--ours <entry>...] [--theirs <entry>...] [--accept-recipients]
safix merge --ours-all [--accept-recipients]
safix merge --theirs-all [--accept-recipients]
safix merge --setup
safix merge --driver <base> <ours> <theirs> <path>
```

Reads conflicting versions from the Git index in the storage repository.
Resolves independent and identical edits automatically and asks on a terminal about competing edits.
The result is encrypted for the current declarations, checked by decryption and staged without committing or continuing Git.
See [Merging encrypted files](../../guides/merging.md) for the driver, examples and recovery.

### Options

```text
--ours <entry>    force stage two for an entry or user/entry; repeat for more entries
--theirs <entry>  force stage three for an entry or user/entry; repeat for more entries
--ours-all        keep stage two for all disputed entries
--theirs-all      keep stage three for all disputed entries
--accept-recipients  approve all listed additions to the current SOPS audience without a prompt
--setup           install the clone-local Git driver and update .gitattributes
--driver          for Git only; merge %O, %A and %B for %P into %A
```

During rebase, stage two is the checkout onto which Git is replaying commits and stage three is the commit being replayed.
Choices apply to the entire group of outputs of a generator.
Named choices override independent edits, but blanket choices do not.
An [open service rotation](../../guides/rotating-secrets.md#recover-after-an-interruption) is an exception: no choice can discard or split it.
If only one branch changed the credential, its saved alternative, definition or timestamp, `merge` takes all four from that branch.
If both branches changed that group, reconcile the credentials at the service before merging.
Without approval, new SOPS recipients prevent staging even if all entries merged automatically.

### What it writes

`merge` stages the resolved encrypted files, their associated public outputs and records, and a regenerated `.sops.yaml` if it conflicted.
It removes an encrypted file when no entries remain.
It does not commit or continue the Git operation.
For a conflicted `safix.toml` vault submodule pointer, it starts or resumes a merge of the two vault commits without committing.
Run safix in the declaration repository, finish the merge in the vault and then [stage the new pointer](../../guides/merging.md#merge-a-vault).

`--setup` writes the driver command and file layouts in the storage repository's local Git configuration and updates `.gitattributes` without staging it.
For signed files and files with service rotations it leaves the conflict for an explicit `safix merge` and review.
`--driver` replaces only the temporary file Git supplies for the current side, and only after verification.

### Exit status

Zero on success, nonzero on refusal.

### Refusals

| Code | When |
| --- | --- |
| `safix::merge` | A choice is missing, declarations are unresolved, a stage is unsafe or installation fails |
| `safix::no_audience_for_file` | No declared audience covers the document |
| `safix::storage_path_unwalkable` | A storage path crosses a symbolic link or `.git` |

## prune

```text
safix prune [--yes]
```

Removes every generated file no declaration names: a public output, a definition record, a `.stamps` record or an `.audience` record under the plaintext-output root (`public/safix` by default) or the generator-records root (`state/safix/definitions` by default), or under the vault's `public` and `state` buckets with a vault declared.
These are the files `check` reports as `safix::check::generated_orphan`, left behind when a declaration was removed or renamed.
In a signed project it also removes archived statements and plans in `.safix/ancestors` that no remaining statement or plan reaches.

The files are listed before anything is removed, and the removal is asked once.
`--yes` answers in advance; without a terminal the answer is read from standard input, and anything but yes, including end of input, declines and removes nothing.
The tracked files are removed in one commit per repository; a file git does not track is removed and named, with nothing to commit for it.

None of these files holds a secret.
A ciphertext document is never removed here, because a stranded one may hold the only copy of a value; it stays `check`'s `safix::check::stranded_value` and the operator's `git rm`.

### Options

```text
--yes  answer the removal confirmation in advance
```

### Exit status

0 once the removal is committed, and when there was nothing to remove.

### Refusals

| Code | When |
| --- | --- |
| `safix::prune_declined` | The removal was declined; nothing was removed |
| `safix::storage_path_unwalkable` | A root is, or sits under, a symbolic link or a `.git` directory |
