---
title: "Vault"
---

## What you will have

This page shows you how to move every ciphertext document, public value and definition record into a second repository whose file names disclose nothing.
The declaration repository computes both the readable names and the opaque ones.
The vault host sees only the opaque ones.

## Steps

1. Declare the vault in `safix.toml`:

   ```toml
   [vault]
   root = "vault"
   naming_key = "<64 or more lowercase hexadecimal characters>"
   ```

   Generate the naming key with `openssl rand -hex 32`.
   It is visible to readers of the declarations, so never use an identity or a password for it.
   When a flake supplies a separate locked input, omit `root` from the file and set `flake.safix.vault.root = inputs.vault;` for the read-only copy.
   To declare both fields in Nix instead, take the second repository as a non-flake input:

   ```nix
   {
     flake.safix.vault = {
       root = inputs.vault;
       namingKey = "<64 or more lowercase hexadecimal characters>";
     };
   }
   ```

   See [`flake.safix.vault.root`](../reference/declarations.md#flakesafixvaultroot) and [`flake.safix.vault.namingKey`](../reference/declarations.md#flakesafixvaultnamingkey).

2. With the Rust resolver, fetch that checkout under your declaration repository.
   For a project with a submodule at `vault`, run:

   ```console
   $ git submodule update --init -- vault
   ```

   To start using a submodule, use `git submodule add <vault-url> vault` and commit the path and `.gitmodules` first.
   If you do not want to pin the version, use `git clone <vault-url> vault` instead and ignore that directory in the declaration repository.
   Safix never fetches a checkout or follows a link to it.
   Add `.sops-vault-rules.yaml` to the vault's own `.gitignore`.

   With the Nix resolver, point the command at the working tree it writes and commits into:

   ```console
   $ export SAFIX_VAULT_ROOT=/home/alice/src/vault
   ```

   Leave this variable unset with the Rust resolver.
   Name the working tree by its resolved path: a path through a symbolic link, such as one under `/tmp` on macOS, is refused.
   See [Environment](../reference/environment.md).

3. Move what is still at the declaration root:

   ```console
   $ safix fix
   ```

   Each readable-layout document, public output and definition record is decrypted under your own identity, re-encrypted into its opaque destination, and then removed from the declaration root.
   Where the vault already holds the document, as after a `safix set` or an interrupted run, it is given the values it lacks, and the readable one is removed once nothing in it is left.
   A name that holds one value on each side stops the run before anything is written, naming both places: delete the one you do not want, a key with `sops unset` and a file with `git rm`, commit, and run it again.
   A declared name that holds no value yet moves nothing and stops nothing; `safix set` writes it into the vault later.
   A value no declaration claims stops the run before anything is written, naming the document and the key: declare it, or delete it with `sops unset`.

4. Commit in the order the run’s closing note names.
   If a flake pins the vault, update that pin afterwards:

   ```console
   $ nix flake update vault
   ```

## Two roots, and which one holds what

The declaration root keeps the declarations, `.sops.yaml` and everything nix evaluates from your own tree.

The vault root holds every ciphertext document, every public value and every definition record, in place of the declaring flake's own storage roots.
The three roots themselves are described in [Storage layout](../concepts/storage-layout.md).

`.sops.yaml` never moves.
A bare run of the encryption tool against a vault-rooted document therefore finds no creation rule above it, and a vault document is not browsable by hand.

`set`, `edit` and `get` are the tools there.
Each renders the disposable rules the write needs, uses them, and removes them again.

## What the opaque names hide, and what they do not

A document's file name, the key inside it, a public value's file name and a definition record's path are each a hash of the naming key, a use-specific tag and the readable name.

So a vault host learns none of the audience, key or secret names the declaring tree carries, while the declaring flake computes both forms and the mapping between them.

Every commit safix makes in the vault carries the one message `chore(safix): update the vault`, because its host reads messages as it reads file names.
What a commit wrote is in the output of the run that made it, and in `safix list` with its dates.

Opacity is a property of names rather than of shape.
A vault host still sees how many documents there are, how many keys each holds, each ciphertext's length, every document's recipient keys, and one commit per write.

## Commit order and the lock bump

A command touching both roots commits the vault first and the declaration root second, with a trailer naming the first commit.

`fix` itself commits nothing.
It prints the order that follows, so the diff is yours to read first.

With a submodule, commands that commit a change in the vault also commit just its path in the outer repository.
Other staged files stay staged.
After a manual commit in the vault, for example after `fix`, review the update and run `git commit -m 'Record the vault commit' -- vault` in the declaration repository.
With a plain nested clone nothing records the version, and safix says so once per run.

When a flake pins the vault, a build sees the commit only after the flake’s lock entry for the vault is updated.
The commit's closing note says so, and names the exact lock command, `nix flake update <input>`, when exactly one lock input settles on the vault root; run it in the declaring flake's directory.
That form needs Nix 2.19 or later.

## The one file safix writes at the vault root

safix writes no `.gitignore` at the declaration root, and exactly one at a vault root, covering only the scratch rules file.

`safix check` reports a declared vault whose own `.gitignore` does not cover that file, and `safix fix` writes the entry when it is missing.
The scratch registry already sweeps those files on every exit path; the ignore rule is the second, independent guarantee, for a scratch file that still exists at the moment `git add` runs.

## Relocating and rolling back

Adopting a vault and abandoning one are the same move in opposite directions, and both are `safix fix`.

```console
$ safix fix                  # readable layout at the declaration root → the vault
$ safix fix --vault-rollback # the vault → readable layout at the declaration root
```

Run `--vault-rollback` while `[vault]` or `flake.safix.vault` is still declared.
The naming key needed to find a vault-rooted entry's readable name is reachable only through the standing declaration.
Remove the declaration and unset `SAFIX_VAULT_ROOT` yourself once it finishes.

Rolling back skips the re-wrap.
It moves documents, outputs and records and nothing else.

## Rotating the naming key

`fix` cannot move a document from one opaque name to another, so a new key means leaving the vault and entering it again.
Start with both repositories committed and `safix check` reporting no drift.

1. Move everything back to the declaration root, with the old key still declared:

   ```console
   $ safix fix --vault-rollback
   ```

   The documents now sit in your working tree under their readable names.
   Commit nothing in either repository until step 3 is done: a commit here would record those names in the declaring flake's history.

2. Put the new key in `[vault]` as `naming_key` or in `flake.safix.vault.namingKey`.
   Changing it before step 1 leaves the old documents in the vault under names nothing computes any more; put the old key back to reach them.

3. Move everything into the vault under its new names, then commit the vault first and the declaration repository second:

   ```console
   $ safix fix
   $ git -C "$SAFIX_VAULT_ROOT" add --all
   $ git -C "$SAFIX_VAULT_ROOT" commit -m "chore(safix): update the vault"
   $ git commit -m "rotate the vault’s naming key" -- safix.toml
   ```

   For Nix declarations, commit the changed `.nix` file instead.
   If a flake pins the vault, run `nix flake update vault`.

The vault's host sees one commit that removes every old name and adds every new one.
Each document is encrypted again under a new data key, but the host can still pair most old documents with new ones by their recipients, their number of keys and the length of each value.
The old names stay in the vault's history, and the old key stays in the declaring flake's, so whoever gets both can still name what the old commits held.
To leave that history behind as well, point `SAFIX_VAULT_ROOT` and `flake.safix.vault.root` at a new, empty repository between steps 1 and 3, and delete the old one.

## What can go wrong

- `safix::vault_unfetched` — fetch the submodule or clone the vault at the declared path.
- `safix::vault_commit_failed` — no declaration commit was attempted; inspect the vault’s status and last commit, then resolve the git error before retrying.
- `safix::vault_record_failed` — the vault commit succeeded; review it and run the printed command in the declaration repository.
- `safix::check::vault_commit_differs` — the checkout and the recorded submodule commit differ.
- `safix::vault_declared_without_root` — Nix declares a vault and `SAFIX_VAULT_ROOT` names no working tree.
- `safix::vault_root_without_declaration` — the variable is set and no vault is declared.
- `safix::vault_not_a_repository` — the path it names is not a repository.
- `safix::vault_root_not_top_level` — the path is inside a repository rather than at its top level.
- `safix::vault_relocation_unreadable` — a file pending relocation could not be read or decrypted under your own identity.
- `safix::vault_relocation_unclaimed` — a document to move holds a value no declaration claims; nothing was changed.
- `safix::vault_relocation_conflict` — a name holds one value at the declaration root and another in the vault; nothing was changed.
- `safix::vault_commit_half_landed` — one of the two commits landed and the other did not.
  The message names which.

Every code is listed in [Refusals](../reference/refusals.md).
