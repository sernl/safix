---
title: "Commands: drift and convergence"
---

This page describes `check`, which reports where the repository disagrees with its declarations, and `fix`, which converges what can be converged without a decision.
What every subcommand shares is in [Command reference](../cli.md).

## check

```text
safix check [--json | --explain] [<user>]
```

Reports drift and changes nothing.
Each finding prints the command that resolves it.
These classes are reported:

- the committed `.sops.yaml` against the policy the declarations imply
- each governed SOPS file's recipients against the audience declared for it
- each governed raw age file's SSH stanzas against the SSH recipients its audience declares, by the four-byte tag age writes into each: a missing, extra or duplicated stanza is drift
- a raw age file holding, or declared to hold, a recipient whose stanza names nobody (X25519, plugin, `scrypt`), as a roster that cannot be audited
- a raw age file whose audience record names its current bytes and an audience that is no longer declared
- declared names with no value, saying which have a generator
- values in a governed file that no declaration claims
- encrypted files under the storage roots that no placement names, with everyone their metadata names outside the current audience of what they hold
- a storage root that is, or sits under, a symbolic link or a `.git` directory, which is not searched for such files
- generated values minted under a generator definition that has changed since
- generated values one of whose dependencies was written after them by `set`, `edit` or `sync`, naming `safix generate --regenerate <user> <entry>` for the dependent entry
- values past the deadline their rotation policy sets

Three findings are notes, which do not fail the run.
`Recipient roster matched by tag only` is a raw age file whose stanzas are all SSH and match its declared SSH recipients one for one: a four-byte tag can be collided with, so the match does not establish which keys the file is wrapped to.
An optional entry with no value is a note.
Under a declaration file, a run that found `sops` or `age` on `PATH` because `SAFIX_SOPS` or `SAFIX_AGE` does not name it notes each tool.
A report holding notes alone closes with `safix: no drift; the note(s) above qualify that.`

`fix` resolves the policy and the recipients.
The others are decisions: a value is minted or typed, an unclaimed value is declared or deleted, a file no placement names is removed after a new value if its readers are to lose it, a value whose generator changed is regenerated or the edit reverted.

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
| `safix::stanza_unreadable`, `safix::document_unreadable` | A SOPS document or its metadata is malformed |
| `safix::stamp_record_unparsable` | A per-value record is not the one line safix writes |

## fix

```text
safix fix [--yes] [--vault-rollback]
```

Regenerates `.sops.yaml` from the declarations, then re-wraps each governed file's data key to the audience that policy declares.
The order matters: re-wrapping first would re-wrap to a policy about to change.
Up to `SAFIX_FIX_CONCURRENCY` files, four by default, are re-wrapped at once.

The governed set is the union of the files the declarations imply and the ones named in [`flake.safix.extraGovernedFiles`](../declarations.md#flakesafixextragovernedfiles).
A file left out of it is not re-wrapped when an audience changes.

A raw age file names its SSH recipients only by tag and its other recipients not at all, so for those files `--yes` authorizes replacing the roster with the declared audience; decryption verifies the bytes, not the previous roster.
After each raw age re-wrap, `fix` writes the entry's audience record, a digest of the declared audience and the SHA-256 of the new bytes.
A later run leaves a raw age file alone while its record names the declared audience and the file's current bytes, and that skip needs no `--yes`.
A write by `set`, `edit`, `generate` or `sync` changes the bytes and so costs one re-wrap on the next `fix --yes`.
A raw age file named only in `extraGovernedFiles` has no record and is re-wrapped on every run.

`fix` is not revocation.
A person removed from an audience has already been able to read every value in the file, and re-wrapping the data key does not take that back; revoking means a new value, with `generate --regenerate` or `set`.
See [Custody](../../concepts/custody.md) and [After removing access](../../guides/after-removing-access.md).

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
```

### What it writes

`.sops.yaml`, every governed file whose recipients change, and each raw age entry's audience record.
With a vault declared, the relocated files.
It commits nothing: re-wrapping every governed file is a diff to read first, with `git diff`.

### Exit status

0 once every file is converged.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_audience_for_file` | A governed file has no declared audience |
| `safix::rewrap_unschedulable` | A re-wrap could not be run |
| `safix::recipients_unreadable` | A governed file's recipients could not be read |
| `safix::vault_relocation_unreadable` | A file did not decrypt during relocation; nothing there changed |
| `safix::mid_operation`, `safix::conflict_entries`, `safix::uncommitted_changes` | The repository is mid-operation, or a file `fix` would rewrite has unmerged entries or changes of yours |
