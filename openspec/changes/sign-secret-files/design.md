# Design

## What signing can and cannot stop

The adversary can push to the repository, or controls the server it is fetched from, and holds no signer's private key.
They may hold an identity that decrypts: a host in the audience is a reader and need not be a signer.

| They do this | What happens |
| --- | --- |
| Replace a file, or one value in it | Every reader refuses it, and so does the next writer |
| Replace a public output, such as a WireGuard public key | The same: the statement covers it |
| Restore an older signed file | A clone checks its observations and newer statements reachable from HEAD; neither a fresh clone nor a Nix build can detect a rewrite that erased all newer evidence |
| Add their key as a signer or recipient in the declarations | The roster no longer matches its signature, and nothing is written or read until a signer signs it |
| Grant an existing recipient a file they did not have | `fix` names who gains the file and a signer has to accept it |
| Remove the signing declaration | A clone that has trusted the repository refuses to go on without it |
| Change a generator, a delivery rule, a store destination or a hook | The command refuses before using that change unless an unrestricted signer reviews and accepts it |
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

A file with no statement in a repository that requires them is refused.
`safix sign <file>` shows the declared and stored entries, readers, uncommitted changes and differences from each signed tip, including tips from former signers.
It warns about restoring earlier content and asks before signing a successor of those tips.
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
- the digests of its parents and a serial one above the highest of theirs, starting at one;
- the identities of entries the file holds, opaque in a vault;
- the SHA-256 of each covered file by path, and the paths that are absent;
- the signer's name.

It holds no value and no digest of a value.
It is written and staged in the same commit as the files it covers.
A declaration may add a name or a record path before a value exists there.
A stored value needs a signed entry identity; a declared record missing from the statement must be absent or still covered by the document it is leaving.
Until the next write, removing a declaration does not remove the signature over a record left behind.

## D5. The roster

The declarations say who signs and which keys everyone has, and whoever can push can edit them.
The roster is a signed copy of the part that matters: the repository's identifier, each signer's name and signing key, each subject's recipients, and which directories a signer is limited to.

The signer of each roster must have unrestricted authority under the same key in that roster and in every parent.
Adoption starts with a self-signed roster.
All of them are kept, so a clone that trusts the third can follow to the seventh, each step signed by someone the step before trusted.
A subject whose recipients differ from the roster's stops every write to a file it is in, and `safix sign --roster` shows the difference and signs a new one.

## D6. Where trust starts

A clone keeps its trust record in the common Git directory shared by linked worktrees, outside the reach of a push.
It remembers the repository identifier, trusted roster, branch tips, statement digests and serials and where each entry was seen.

- The person who adopts signing has it from the start.
- Anyone else runs `safix trust`, which prints the repository identifier, roster digest, signing fingerprints, limits and recipients to compare with a colleague's, and asks.
  Until then every command that reads or writes a value refuses in a repository that requires signatures; nothing is trusted by default.
- `SAFIX_TRUSTED_ROSTER` pins the digest of the current roster or one of its ancestors in protected CI settings.
  A clone with local memory also checks that memory; the pin does not replace it.
  Advance the pin on removal or replacement, including a directory-limited key.
- A nix build takes the signers from the configuration it builds, for the reason in the table above.
- A machine without Nix keeps its record in a file only root can write, made by `safix host setup`, which shows the fingerprints and asks.
  Its installer verifies the bundle against that record at every installation and every boot, before decrypting.

Once a clone has a record, a repository without a signing declaration is refused there until `safix trust --forget`.

## D7. Older versions

Each branch remembers the statement's digest and serial for each file.
Detached checkouts share a separate record and also check whether another branch has seen a successor.
Only the exact tip of a local branch remembering that version qualifies for the branch exception.
The detached roster check follows the default branch of `origin`, or `main` if none is recorded.
A submodule follows the branch of the checkout that pins it.
The clone remembers the roster digest for each branch and the ancestry of the highest roster seen anywhere.
Each branch must descend from its own record, with every step signed under every parent.
An earlier branch can still use an ancestor of the highest roster, or a parallel line if every step outside their shared history was signed by a key still authorized to change that highest roster.
On an unfamiliar branch an earlier roster or one restoring a removed signer or recipient requires `--allow-older` and must be a known ancestor.
This exception never resets a branch record and cannot admit an unrelated or parallel roster.
A file must match or descend from the version remembered for this branch and not skip a verified successor in reachable history.
An equal or higher serial is not proof of descent.
A historical statement counts only with its parents present and a serial one higher than the highest parent, or as the first version at serial one.
A moved entry cannot return to a file it left without a statement naming it there.
Seeing an older file for the first time on another branch prints a note instead of refusing it.
`--allow-older` accepts an older version for one run and names the file without lowering the record.
A shallow clone warns that it cannot check missing versions or verify the order of a statement whose parents are missing.
A fresh clone cannot detect removed history, and a Nix build has no record of earlier generations.
A machine without Nix remembers the highest serial it installed, so a deployment of older files is refused there, and `safix host rollback` is the deliberate way back.

## D8. Signing in every writing command, without surprises

The key is tried before a value is asked for or minted, by signing a fixed text under a namespace of its own, so a missing key costs nothing typed.
A hardware key that wants a touch is asked once for a run where the format allows, and otherwise once for each file; the run says how many.
The workstation timer and CI need a key without a touch, so a signer may be a named key that belongs to no person, limited to the directories it rotates.

Before giving access, the command groups grants by holder and key, including the first write of an entry into a file others can already read.
Only the author gaining access needs no approval.
A signed `fix` commits the statements and files with their policy.
A changed value pulled from another store's file inside either repository requires a separate terminal confirmation naming that file.
This is approval of its unverified origin, not of a recipient, and fallback cannot supply it.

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

`safix sign --adopt` requires clean checkouts and current raw age audience records.
It lists the entries, files, signers, recipients and rules before signing.
It commits the statements with the first roster and the signed rules, or commits the vault statements first and records the submodule pointer with the roster and rules.
It vouches for the files as they are that day, and says so: it cannot show that nothing was replaced before.

Removing signing is a change to the declarations that each clone has to accept with `safix trust --forget`.

`safix.installer.validate = false` skips the build's check, so evaluation refuses it in a repository that requires signatures.

A safix older than 0.9.0 does not know signatures: it reads such a repository without checking and writes files the others refuse.
The declaration carries a field older resolvers refuse by name, so that they stop instead.

## D12. Sign the rules a command acts on

`.safix/declarations` belongs to the declaration repository, not to a separate vault.
It binds a sorted map of named parts to the repository identifier, signer, serial and parent digests under the SSH namespace `safix-declarations@safix`.
Only an unrestricted signer can approve it.
For example, `delivery/default/site` holds the effective delivery instructions for `site` in the default profile.
Keeping their text rather than only a digest lets the reviewer compare the old and new instructions without trusting an earlier checkout.

Both resolvers supply the effective rules after inheritance and defaults.
These include delivery and scope rules, fallback and prompt settings, generators with their inputs and validation, rotation, mappings with their store settings, hooks and policies for access reasons, age plugins and vault routing.
Commands compare the selected parts in both directions, so deletion is a change too.
`check` compares the whole map.
The record follows the same branch and descent checks as a file statement.
During a merge, independent changes combine without a question, but a disputed resolution requires a signer to review the differences against both parents.

Signing whole source files would make comments, descriptions and adding plain stored entries require approval, while missing rules inherited from other files.
The encrypted files, roster and machine plans already have their own signatures.
The Nix installer consumes none of these CLI rules: its trusted configuration supplies the installation plan and its build verifies the files.

## Verification by command

Test names below are unique filters in `crates/safix/tests/signing.rs` unless another target is named.
`signed_write_and_substitution` replaces a file with one freshly encrypted for the same audience.
`challenge_the_author` removes the signing key before a write.
The table distinguishes writing a signed document from editing declarations, copying ciphertext or writing to a different store.

| Command | Input and effect | Substitution or review test | Key before input test |
| --- | --- | --- | --- |
| `set`, `edit` | Verify the old file; sign the changed file and records | `signed_write_and_substitution`, `losing_the_key_after_the_probe` | `challenge_the_author` |
| `import` | Read an external source; write through `set` | `signed_write_and_substitution` | `challenge_the_author` |
| `get`, `view`, `env`, `run` | Read selected files or public outputs for display, export or execution | `signed_write_and_substitution`, `a_forged_public_output`, `unrelated_damage` | Read only |
| `list` | Read presence and timestamps | `signed_write_and_substitution` | Read only |
| `credential` | Deliver selected values to a helper | `credential_delivery` | Read only |
| `provider` | Answer presence and value requests | `secretspec_provider`: `neither_presence_nor_delivery` | Read only |
| `generate`, `rotate` | Read dependencies and records; sign generated files, public outputs and records | `signed_write_and_substitution`, `a_script_never_sees`, `unsigned_input_never_reaches`, `a_generated_public_output` | `a_generator_and_rotation_probe` |
| `check` | Verify every statement and report unclaimed files without decryption | `pinned_ci_detects`, `a_stray_ciphertext`, `a_replaced_roster_record` | Read only |
| `fix` | Verify before rewrapping or moving files; approve grants together and commit the policy | `a_recovery_key_grant`, `vault_relocation_authenticates`, `sharing_with_an_existing_reader` | `challenge_the_author` |
| `merge` | Verify the base and both sides; sign the staged resolution, including roster and vault conflicts | `a_signed_driver_leaves`, `gitlink_input_is_authenticated`, `signed_gitlink_merge`, `independent_roster_updates` | `conflicting_ciphertexts` |
| `prune` | Verify retained files and remove obsolete companions and statements | `signed_write_and_substitution` | `pruning_an_orphan` |
| `audit`, `sync` | Compare with another store; a changed pull from a repository file needs separate approval | `signed_write_and_substitution`, `a_repository_pull_needs_the_signer` | `an_inbound_sync` for possible pulls; none for audit or export |
| `migrate` | Read an external source; verify and sign declared destinations | `a_declared_migration` | `a_declared_migration` |
| `adduser`, `group`, `enroll` | Review and sign recipient changes; enrollment also checks files before a rewrap | `recipient_edits_require_review`, `signed_write_and_substitution` for enrollment | `missing_roster_key` |
| `rotation` | Edit policy, not the value or recipient set | `recipient_edits_require_review` | No signed write |
| `sign` | Review each tip, the audience, roster changes and old versions before signing | `revoked_signatures`, `starting_over_requires_the_raw_age_audience`, `adopting_and_reviewing_a_detached_submodule` | `challenge_the_author` |
| `trust` | Compare, save or forget local trust; display the protected CI pin | `piped_confirmation_cannot_replace_trust`, `ci_pins_the_removal_of_a_restricted_key` | No signing key |
| `upload` | Check the declared machine recipient before seeding an identity | `a_changed_machine_input` | No signed file write |
| `bundle`, `deploy` | Read verified ciphertext for a directory or transport | `a_changed_machine_input` | No signed file write |
| `install` | Verify manifest inputs in signed check mode | `safix-signed-system`, `safix-signed-home`, `safix-signed-pending`, `safix-signed-public` | Read only at verification |
| `host` | Read a bundle or a checkout through `host/checkout.rs` without a workspace | Machine trust boundary in D10, not a CLI verification witness | No file signing key |
| `init`, `keygen`, `identity`, `log`, `schema`, `completions` | Initialize declarations, manage identities, read the access log or emit static metadata; no governed values | Not applicable | No signed file write |

`Workspace::vault_absolute` returns the session's copy of verified bytes for a signed file.
`safix-signed-storage` checks raw repository access against the reviewed functions and counts in `modules/flake/checks/signed-storage.pl`, including a second run with an extra reader that must fail.
This is a guard against accidental new paths, not a sandbox for hostile Rust code.

## Evidence for the threat model

| Change | Witness or limit |
| --- | --- |
| File or entry replaced | `signed_write_and_substitution`, `raw_age_and_its_recipient_record`, `pinned_ci_detects` |
| Public output replaced | `a_forged_public_output`, `safix-signed-public` |
| Older version restored | `restored_commit_is_refused`, `a_detached_linked_checkout`, `branch_switch_is_not_a_replay` |
| Signer or recipient added without approval | `a_replaced_roster_record`, `sharing_with_an_existing_reader` |
| Existing reader granted another file | `sharing_with_an_existing_reader` |
| Signing declaration removed | `a_replaced_roster_record` |
| NixOS configuration itself replaced | Outside the guarantee; `safix-signed-builds-vm` tests a substituted vault under a trusted configuration |
| Deployment file replaced | `a_changed_machine_input` tests the sender; installation and boot require D10 |
| Machine plan changed | D10 requires independent verification on the receiving machine; checking the sender's files does not establish this |
