---
title: "Identity backup"
---

## What you will have

This page shows you how to mint an identity, back it up so that the backup is provably openable, and restore it onto an empty destination.
At the end you hold a recovery package that was decrypted and checked before it was written, using a key that is not the key it protects.

## Steps

1. Mint the identity on your own machine, as yourself:

   ```console
   $ safix keygen --kind age
   ```

   The public half and what to do with it are printed.
   The private half never is.

   The age form appends to the managed key file and never truncates it.
   The encryption tool tries every identity in that file, so a second identity beside a first is a working state, and overwriting is how somebody loses the key to everything they hold.

   The identity `keygen` appends is hybrid post-quantum (`AGE-SECRET-KEY-PQ-1…`), and `--classic` appends a classic X25519 one instead; the backup and restore below carry both kinds.
   See [`keygen`](../reference/cli/people-and-identities.md#keygen) for its size and the sops and age versions a reader needs.

2. Use the GnuPG profile instead where you want a certificate with an expiry:

   ```console
   $ safix keygen --kind pgp --uid "Alice <alice@example.com>" --expires 2y
   ```

   It creates an expiring Ed25519 certification primary with a cv25519 encryption subkey.
   Upstream pinentry handles the passphrase, including confirmation and any export prompt needed to verify the complete private key.
   An existing compatible key is neither weakened nor replaced.

3. Print the public recipient of the identity already minted here, without minting anything:

   ```console
   $ safix keygen --show
   ```

4. Create and retain a separate recovery identity, then back up against it:

   ```console
   $ safix identity backup age /secure/offline/age-backup.json \
       --recipient age1RECOVERY... --age-key-file /secure/recovery/identity.txt
   ```

   Use `backup pgp` for the managed GnuPG keyring.
   `--gnupg-home` selects an explicit recovery keyring instead of an age recovery file.
   A GnuPG recipient is written `pgp:FULL_UPPERCASE_FINGERPRINT`.
   A backup is recorded in the [access log](../concepts/access-log.md), and takes `--reason <text>` like any verb that reveals a value; in a coding-agent session the flag is required.

5. Restore onto an empty destination, which is also how a recovery drill is run:

   ```console
   $ safix identity restore /secure/offline/age-backup.json \
       --age-key-file /secure/recovery/identity.txt
   ```

   Do not remove the working identity to test a backup.
   Select an empty managed destination and restore into that.

## The independence rule

A backup is only as good as the separate thing that opens it.
So the recovery identity has to be independent of the identity being backed up, and a self-only backup is refused: a key cannot be its own recovery path.

Backup does not stop at encrypting.
It decrypts the package again with the recovery identities you named, and verifies every private primary and subkey, before the package is published.

Protect the recovery identity yourself.
Nothing here escrows it for you.

The same rule decides a person's independence from an operator.
Leaving [`flake.safix.users.<name>.recoveryRecipients`](../reference/declarations.md#flakesafixusersnamerecoveryrecipients) empty keeps their custody independent at a cost no later edit undoes: with only their activation key, losing it makes their files unopenable by everyone, operator included.
An offline master key or a hardware token the person holds is the mitigation that keeps the independence — see [Hardware keys](hardware-keys.md).
A key that opens a few chosen values rather than everything one person holds is a [recovery key](recovery-keys.md).

## Where the private material lives

The managed age file is `SAFIX_AGE_KEY_FILE`, or `sops/age/keys.txt` under `$XDG_CONFIG_HOME` or `~/.config`.
On macOS it is `~/Library/Application Support/sops/age/keys.txt` instead where `XDG_CONFIG_HOME` is unset and only that file exists.
The managed keyring is `SAFIX_GNUPGHOME`, or a path under the user's data directory.
Both are listed in [Environment](../reference/environment.md).

Private files use mode `0600` and private directories `0700`.
Private custody paths have to lie outside repositories and outside the Nix store, with no symlinked ancestor.

An ordinary read offers one age identity file, the SSH private keys and one GnuPG keyring that safix finds, one kind at a time, and sops finds none by itself.
`SOPS_AGE_KEY_FILE` and `GNUPGHOME` come before the managed file and keyring.
`SAFIX_AGE_SSH_KEY_PATHS` names the SSH keys in place of `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`, and set to the empty string it offers none.
[Which identity decrypts](../reference/environment.md#which-identity-decrypts) states the whole rule, and a read that no identity opens prints where each kind was looked for.

Migration, installation and recovery verification use their explicitly configured identities instead.
An ambient key cannot rescue an incorrect target credential.

Output from these verbs contains public recipients and custody instructions, never private key bytes.

## Moving to a hybrid identity

A classic X25519 identity, which `safix keygen` minted by default before 0.7.0, keeps working; nothing replaces it for you.
`safix keygen --show` prints the recipient you hold, and a hybrid one begins `age1pq1`.
To move to a hybrid one:

1. Mint it beside the old one:

   ```sh
   safix keygen --kind age
   ```

   It is appended to the same identity file, and the printed `age1pq1…` recipient is the new public half.
   Keep the old identity in the file: earlier commits are encrypted to it.
2. Replace your recipient in your declaration with the printed one, where `safix adduser` or `safix init` wrote it, and commit the declaration.
3. Re-wrap every file to the new audience:

   ```sh
   safix fix --yes
   ```

   Every SOPS file is re-wrapped to the hybrid recipient, and because your classic recipient leaves its audience, each one is re-encrypted under a new data key in the same run, so nothing written afterwards opens with the old key.
   A raw age file whose audience also holds a machine, an SSH key or a hardware key is refused as `safix::raw_age_recipients_mixed` before anything is written, because age cannot encrypt one file to both kinds; keep such a value in a SOPS format, or stay classic.
4. Review and commit the re-wrapped files, then back the new identity up as above with an independent recovery recipient.
5. Where the old identity may have been exposed, re-mint the values it could open with `safix rotate`; re-wrapping changes who can open a file from now on, not what an old commit holds.

## What can go wrong

- `safix::keygen_for_someone_else` — minting an identity for another person needs `--for-someone-else`, because doing it means holding their private key.
- `safix::keygen_no_identity_yet` — `--show` found nothing minted on this machine.
  Plain `keygen` is the remedy.
- `safix::keygen_no_public_key` — the minted identity yielded no public half to print.
- `safix::keygen_failed` — the underlying key generation failed.
- `safix::keygen_kind_mismatch` — `age-keygen` minted a classic identity where a hybrid one was asked for, or the reverse, and nothing was appended.
- `safix::key_management` — the refusal `identity backup` and `identity restore` report under.
  Its message names which case was hit.

Backup refuses a self-only recovery set, a recovery keygrip shared with the key being backed up, a hardware stub, an incomplete primary-key export, a private-key file with no corresponding public certificate, and a destination that already exists.

Restore refuses an existing age file, a colliding GnuPG fingerprint or private keygrip, two different certificates sharing one private key, and a private component absent from the public keyring.

Every code is listed in [Refusals](../reference/refusals.md).
