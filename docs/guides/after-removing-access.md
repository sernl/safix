---
title: "After removing access"
---

## What you will have

This page shows you the sequence that follows taking somebody out of an audience.
At the end the declarations, the recipient policy and the ciphertext agree again, the value they could read has been replaced, and the machines that use it have picked up the new one.

Re-wrapping is not the point of the sequence; minting a new value is.
See the revocation rule in [Custody](../concepts/custody.md).

## Steps

1. Remove the access.
   For a group, the command edits the `members` list in that group's own module file and commits it with a regenerated `.sops.yaml`:

   ```console
   $ safix group remove oncall bob
   ```

   The command removes `bob` from `members` under `[groups.oncall]` in `safix.toml` or from `flake.safix.groups.oncall.members` in `safix/groups/oncall.nix`.
   It commits the declaration and `.sops.yaml` together.

   For a grant, delete the declaration:

   ```nix
   {
     # was: flake.safix.users.alice.sharedWith.bob.deploy-key = { };
   }
   ```

   See [`flake.safix.groups.<name>.members`](../reference/declarations.md#flakesafixgroupsnamemembers) and [`flake.safix.users.<name>.sharedWith`](../reference/declarations.md#flakesafixusersnamesharedwith).

   For the same grant in `safix.toml`, remove the person from the entry's `shared_with` or `carried_by` list and commit.

   For a recovery key, take its name out of the entry's `recoverableBy`, or `recoverable_by` in `safix.toml`; the entry then moves as a removed grant moves it.

2. Read the shrink:

   ```console
   $ safix check
   ```

   For a group, the file stays where it is and its audience narrows: the report names each file whose recipients the declarations no longer carry, lists whose keys those are, and names what mints a new value for each name the file holds.

   A removed grant changes the entry's audience, so the entry moves to the file of its new audience, and `check` reports it as holding no value there.
   When the old file held nothing else, no placement names it any more, and `check` reports it as a stranded file: it names the file, the entries it holds, and everyone who can open it outside their current audience, by name or, for someone no longer declared, by key.
   The old file stays in the tree, still encrypted to the old audience, until you remove it in step 4.

3. Align the ciphertext with the policy:

   ```console
   $ safix fix
   ```

   This regenerates `.sops.yaml`, then re-wraps each governed file's data key to the audience the policy declares.
   A file that lost a recipient is also re-encrypted under a new data key, so the removed person cannot read a value written into it from now on with the data key they unwrapped from an earlier commit.
   Every value in such a file gets new ciphertext, so its diff covers the whole file.
   A stranded file is not governed, so `fix` neither re-wraps nor removes it.
   It commits nothing, so the diff is yours to read first.

4. Mint a new value for every name that person could read.
   For a hand-typed value:

   ```console
   $ safix set alice deploy-key
   ```

   For a generated one, which also re-runs everything downstream of it:

   ```console
   $ safix rotate alice deploy-key
   ```

   [Rotating secrets](rotating-secrets.md) covers the scheduled form of this step, and what `rotate` refuses for a value no generator mints.

   After a removed grant, the new value lands in the entry's new file.
   Once every name the old file held has a new value, remove the old file, here for a grant from alice to bob, by the command the stranded-file finding names:

   ```console
   $ git rm -- 'secrets/safix/shared/alice,bob/secrets.yaml'
   ```

   Removing it keeps later checkouts from carrying it and takes nothing out of history: every earlier commit still opens with bob's identity, which is why the values are new.

5. Let the machines take the new value.
   Each profile's next rebuild installs it, and the units you declared on the entry are acted on because the installed value changed:

   ```nix
   {
     flake.safix.users.alice.private.deploy-key.restartUnits = [ "deploy.service" ];
   }
   ```

   See [Templates and services](templates-and-services.md) for when a unit is restarted and when it is not.
   On a machine without a nix profile, a process that receives the value through `safix run` or `safix env` reads the new one when it is next started; see [Process delivery](process-delivery.md).

## Which names need a new value

Every name in every file whose audience that subject was in.
One document has one data key, so the whole file was readable, not only the entry you had in mind.

`safix check` answers this for you: each finding of a narrowed audience carries the list of names the file holds and how each is minted.
Work that list rather than your memory of what they used.

A value nobody outside the remaining audience has ever held is not on the list, because the file never named them.

## What can go wrong

- `safix::unknown_group` and `safix::unknown_subject` — the group or the member you named is not declared.
- `safix::no_group_declaration` — no module file declares that group's `members`, so there is nothing to edit.
- `safix::unparsable` — the group's module file is not in a shape the editor can rewrite.
  Edit it by hand and rerun `safix fix`.
- `safix::actor_undeclared` — the commit identity the repository resolves is not a person the declarations name.
  `git config user.name` is the remedy.
- `safix::check::recipient_drift` — reported by `check` for exactly the shrink from step 1; it clears after step 3.
- `safix::check::stranded_value` — raised by `check` for an old file no placement names; `fix` does not clear it, and removing the file does.
  It clears whether or not a new value was minted first, because `check` does not verify rotation; step 4 mints first for the reason in [Custody](../concepts/custody.md).
- `safix::cascade_declined` — you were shown the set of downstream generators the rotation would re-run and declined.
  Nothing ran.
- `safix::no_value_yet` — the name has no value to replace, which is a state of the declarations rather than of the removal.

Every code is listed in [Refusals](../reference/refusals.md).
