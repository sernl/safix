---
title: "Recovery keys"
---

## What you will have

This page shows you how to let one more key open one secret, and nothing else you hold.
At the end the production database password opens with a key kept in a safe, your other secrets do not, and you have proved both.

A person's own spare key is a different thing: a [recovery recipient](../concepts/custody.md#recovery-recipients) opens everything that person holds.
Use a recovery key when the spare should open a few values you chose, or when somebody else keeps it.

## Mint the key away from the repository

Make the key on the machine or the medium it will be kept on, and carry only its public half to the repository.

```console
$ age-keygen -o /media/offsite/key.txt
Public key: age1...
```

A hardware card, a recipient of a [declared plugin](../reference/declarations.md#flakesafixageplugins) and an SSH public key work as well.
The key may be nobody else's: a recipient that a person, a machine, an organization or another recovery key already declares is refused.
An SSH key and the age recipient converted from it are one key in two spellings, and safix cannot tell that they are.

## Declare it and name it on the secret

```toml title="modules/flake/checks/declaration-file/fixtures/guide-recovery-keys/safix.toml#recovery-key"
[recovery_keys.offsite]
recipient = "age1fixturedeclfff0000000000000000000000000000000000000000000000"
note = "in the safe deposit box, on two USB sticks"

[profiles.default]
PRODUCTION_DB = { held_by = "alice", recoverable_by = ["offsite"] }
API_TOKEN = { held_by = "alice" }
```

With nix the same declaration is:

```nix
{
  flake.safix.recoveryKeys.offsite = {
    recipient = "age1...";
    note = "in the safe deposit box, on two USB sticks";
  };

  flake.safix.users.alice.private = {
    production_db.recoverableBy = [ "offsite" ];
    api_token = { };
  };
}
```

The note is required, because it is what finds the key on the day somebody needs it.

## Apply it

```console
$ safix fix
$ safix set alice production_db
```

`fix` regenerates `.sops.yaml` with a rule for the new file and lists what each recovery key opens.
A value set after that is encrypted to alice and to the key.

`production_db` now lives in `secrets/safix/shared/alice,offsite/secrets.yaml` and `api_token` stays in alice's own file.
A sops file opens as a whole, so a key for one value needs a file of its own.

### When the secret already had a value

Naming a key moves the entry to another file, and `fix` does not move values between files.
`safix check` names the old file and prints the two commands that finish the move.
The first carries the value over on a pipe, so that it never touches the disk:

```console
$ sops decrypt --extract '["production_db"]' secrets/safix/users/alice/secrets.yaml | safix set alice production_db
$ sops unset secrets/safix/users/alice/secrets.yaml '["production_db"]'
```

When nothing else was placed in the old file, the second command is `git rm` of the file instead.
Commit what it leaves.
With a [vault](vault.md) declared, file names say nothing about who can open them, so `check` reports the missing value and the leftover file without joining them; set the value again and remove the file it names.

## Prove it

Offer safix that key and no other:

```console
$ SOPS_AGE_KEY_FILE=/media/offsite/key.txt SAFIX_IDENTITY_ORDER=file safix get alice production_db > /dev/null
$ SOPS_AGE_KEY_FILE=/media/offsite/key.txt SAFIX_IDENTITY_ORDER=file safix get alice api_token > /dev/null
```

The first succeeds and the second is refused.
Unset `SOPS_AGE_KEY` and `SOPS_AGE_KEY_CMD` for the run if you use them, because each is another identity.
For an SSH key set `SAFIX_IDENTITY_ORDER=ssh` and name the private half in `SAFIX_AGE_SSH_KEY_PATHS`.

`safix check` ends with every recovery key and every entry it opens, `safix audit` ends with the same list, and `safix list` marks each entry that has one.

## When the key is used, lost or no longer wanted

- **Used.** Whoever opened a value with it has read that value.
  Set a new one if the emergency should not leave them with it.
- **Replaced.** Change `recipient` in place and run `safix fix`.
  Each file gets a new data key, so the old key opens nothing written afterwards.
- **Lost, or no longer wanted.** Drop its name from `recoverable_by`, run `safix fix`, and set a new value as `safix check` asks.
  Carrying the old value over would leave it readable: the key still opens every commit that holds the old file.
