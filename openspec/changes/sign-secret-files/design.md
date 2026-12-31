# Design

## What signing can and cannot stop

The adversary can push to the repository, or controls the server it is fetched from, and holds no signer's private key.
They may hold an identity that decrypts: a host in the audience is a reader and need not be a signer.

| They do this | What happens |
| --- | --- |
| Replace a file, or one value in it | Every reader refuses it, and so does the next writer |
| Replace a public output, such as a WireGuard public key | The same: the statement covers it |
| Restore an older signed file | A clone that has seen the newer one refuses it; a new clone and a nix build cannot tell |
| Add their key as a signer or recipient in the declarations | The roster no longer matches its signature, and nothing is written or read until a signer signs it |
| Grant an existing recipient a file they did not have | `fix` names who gains the file and a signer has to accept it |
| Remove the signing declaration | A clone that has trusted the repository refuses to go on without it |
| Change the NixOS configuration in the same repository | Nothing here helps: whoever writes a host's configuration controls the host |
| Replace a secret in what is deployed to a machine without Nix | The machine holds its own list of signers and refuses the bundle |
| Change in `safix.toml` what such a machine installs, where, or with which program it reads its key | The machine's plan no longer matches its signature: the machine refuses it, and a signer who deploys is shown the difference first |

The NixOS row bounds the claim for hosts that Nix configures.
A build's check protects a host where the secrets come from another place than its configuration, as a vault does, or where some people may change only the secret files.
Everywhere else the protection is in the clones of the people who read, write and deploy.

A signer who acts in bad faith, or whose key is stolen, can sign anything.
The statement names them.

## D1. A signature covers a file, not an entry

Every write draws a new data key for the file and so re-encrypts every value in it.
A signature over one entry's ciphertext would be void after a write to its neighbour, and a signature over the plaintext has to be stored inside the encrypted document, where `check` and a nix build cannot read it.

A statement therefore covers one encrypted file, and with it the public outputs, timestamp records and definition records of the entries that file holds.
Who may sign is declared for the repository and may be narrowed by audience directory, and not by entry.

*Rejected:* a signature per entry inside the document.
It would allow writers per entry, at the price of verification only by readers, extra keys in documents other tools read, and no answer for binary and raw age files.

*Rejected:* one statement for the whole repository.
Any two branches that write anything would conflict in it.

## D2. The writer verifies before it signs

`set` changes one entry and re-encrypts the others from what it finds.
Signing the result vouches for all of them.
So a writer verifies the file's statement before decrypting it, and refuses to write into a file that does not verify.
The same holds for `fix`, which re-wraps, and for `merge`, which verifies both sides.

A file with no statement in a repository that requires them is refused, and `safix sign <file>` is the way back: it says which entries the file holds and which commits changed it since the last valid statement, and asks.
It is the only command that signs a file that did not verify.

## D3. SSH signatures, made by `ssh-keygen`

`ssh-keygen -Y sign` and `-Y verify` with the namespace `safix-statement@safix` for files and `safix-roster@safix` for the roster.
A namespace keeps a signature made for git, or by git, from being accepted here.
People already hold such keys, an agent or a hardware key can hold the private half, and no cryptography is added to safix.

safix passes a path to a public key or a private key file to `ssh-keygen` and never reads a private key itself.
The key is chosen by `[signing] key` in the user's own configuration, or by `SAFIX_SIGNING_KEY`, never by the repository.

The four cases a verifier has to tell apart were run inside a nix build sandbox: a valid statement was accepted, and a changed statement, another key and another namespace were refused.

Everything here works alike in nix and in `safix.toml`, on Linux and macOS, with the `ssh-keygen` every supported system already has.

*Rejected:* signed git commits.
A nix build sees a tree and no commits, and a signed merge or squash says nothing about who wrote which file.
They remain a good companion, because they cover the configuration as well.

*Rejected:* deriving a signing key from an age identity.
Every reader, each host included, would then be a writer.

## D4. The statement

One file beside the records, at a path the resolver gives as it gives the others, opaque in a vault.
It holds, in one canonical text form, then the armored signature:

- the format's version;
- the repository's identifier, a random number the roster holds, so that a statement is not valid in another repository of the same people;
- the encrypted file's path, so that two files cannot be exchanged;
- a serial number, one more than the statement it replaces, and the digest of that statement, or of both after a merge;
- the SHA-256 of each covered file by path, and the paths that are absent;
- the signer's name.

It holds no value and no digest of a value.
It is written and staged in the same commit as the files it covers.

## D5. The roster

The declarations say who signs and which keys everyone has, and whoever can push can edit them.
The roster is a signed copy of the part that matters: the repository's identifier, each signer's name and signing key, each subject's recipients, and which directories a signer is limited to.

Each roster has a serial number and is signed by a signer of the roster before it.
All of them are kept, so a clone that trusts the third can follow to the seventh, each step signed by someone the step before trusted.
A subject whose recipients differ from the roster's stops every write to a file it is in, and `safix sign --roster` shows the difference and signs a new one.

## D6. Where trust starts

A clone's trust is a record in its git directory, which a push cannot reach: the repository's identifier, the roster's digest and serial, and the highest serial seen for each file.

- The person who adopts signing has it from the start.
- Anyone else runs `safix trust`, which prints the signers' fingerprints to compare with a colleague's, and asks.
  Until then every command that reads or writes a value refuses in a repository that requires signatures; nothing is trusted by default.
- CI has no memory, so `SAFIX_TRUSTED_SIGNERS` names the fingerprints it starts from.
- A nix build takes the signers from the configuration it builds, for the reason in the table above.
- A machine without Nix keeps its record in a file only root can write, made by `safix host setup`, which shows the fingerprints and asks.
  Its installer verifies the bundle against that record at every installation and every boot, before decrypting.

Once a clone has a record, a repository without a signing declaration is refused there until `safix trust --forget`.

## D7. Older versions

The clone records the highest serial for each file on each branch, shared across linked worktrees.
Detached HEAD uses the default branch of `origin`, or `main` if no default is recorded.
Commands refuse an older statement than that record or any verified statement reachable from HEAD, including when a commit restores an old version.
Seeing an older file for the first time on another branch prints a note instead of refusing it.
`--allow-older` accepts an older version for one run and names the file without lowering the record.
A shallow clone warns that it cannot check complete history.
A fresh clone cannot detect removed history, and a Nix build has no record of earlier generations.
A machine without Nix remembers the highest serial it installed, so a deployment of older files is refused there, and `safix host rollback` is the deliberate way back.

## D8. Signing in every writing command, without surprises

The key is tried before a value is asked for or minted, by signing a fixed text under a namespace of its own, so a missing key costs nothing typed.
A hardware key that wants a touch is asked once for a run where the format allows, and otherwise once for each file; the run says how many.
The workstation timer and CI need a key without a touch, so a signer may be a named key that belongs to no person, limited to the directories it rotates.

A run that fails to sign writes and commits nothing.

## D9. Losing a key

A signer whose key is lost is given a new one by another signer, through the roster.
With one signer and the key gone, nobody can sign the next roster: `safix sign --new-roster` starts a new one with a new identifier, every clone refuses it, and each person compares fingerprints with `safix trust` again.
`safix check` notes a repository with one signer.

A stolen key is removed from the roster.
Files it signed before stay valid in form, so `safix sign --roster` lists the files whose latest statement is by a removed key, and they are refused until another signer signs them.

## D10. A machine's plan is signed too

On a machine without Nix the declarations decide more than who reads a value.
A template puts text of its author's choosing at a path of their choosing as root, a path can replace a file, a unit is restarted, and `ssh_key_command` names a program that root runs at boot.
Signed secrets with an unsigned plan would leave whoever can push in control of the machine.

Each such machine therefore has a statement over its whole manifest: every entry with its source, path, owner, mode, phase and units, every template's text, the conversions, and the identity and installer settings.
It names the machine, so a plan signed for one is refused by another, and it has a serial of its own.

- `safix check` reports a machine whose plan differs from its statement.
- `safix sign --machine <name>` and `safix deploy` show what changed since the signed plan and ask before signing; without a terminal they refuse.
- `safix host update`, on a machine that pulls from a clone, cannot sign and installs only a plan that a signer has signed.
- The machine verifies the plan and then every file it names, before it decrypts or writes anything, at installation and at boot.

Where Nix builds the machine, the plan is part of a configuration that signing does not cover, as the table says.

*Rejected:* signing `safix.toml` itself.
Every edit, a description included, would need a signature, and `extends` spreads it over files, while what a machine does is the thing to approve.

## D11. Adoption and removal

`safix sign --adopt` needs a clean tree, lists every file with its entries, writes the first roster and a statement for each file in one commit.
It vouches for the files as they are that day, and says so: it cannot show that nothing was replaced before.

Removing signing is a change to the declarations that each clone has to accept with `safix trust --forget`.

`safix.installer.validate = false` skips the build's check, so evaluation refuses it in a repository that requires signatures.

A safix older than 0.9.0 does not know signatures: it reads such a repository without checking and writes files the others refuse.
The declaration carries a field older resolvers refuse by name, so that they stop instead.
