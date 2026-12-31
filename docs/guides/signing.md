# Signing secret files

Anyone who knows your colleagues' public keys can encrypt a file for them, so encryption alone does not say who wrote a value.
With signing switched on, safix refuses a secret file unless one of the people you named signed exactly that version of it.
It uses the SSH keys you already know, through `ssh-keygen`, and is off until you declare it.

In daily work little changes.
`safix set`, `generate`, `rotate` and the other writing commands sign what they write, and every reading command checks first.
You are asked only when someone gains access to a value, or when a rule changes that decides where values go or how they are made.

| You want to | Run |
| --- | --- |
| Switch signing on in a project | [`safix sign --adopt`](#adopt-signing) |
| Use a signed project on another computer | [`safix trust`](#adopt-signing) |
| Accept a change of people or keys | [`safix sign --roster`](#change-readers-or-signers) |
| Accept a file changed by hand | [`safix sign <file>`](#review-a-change) |
| Accept a changed rule | [`safix sign --declarations`](#review-a-declaration) |
| Protect a machine without Nix | [`safix host trust`](#sign-an-installation-plan) |

A signature says that a signer vouched for the ciphertext, the public outputs beside it and safix's records about it.
It does not sign the programs in the repository or decide whether a value is correct.

## Before you begin

Update the CLI, any flake input and every machine that reads the project together.
Leave signing off until all readers are ready.
Without a signing declaration, no conversion or SSH signing tool is needed.
For a signed project install OpenSSH with `ssh-keygen -Y sign` and `-Y verify` on every reader and writer.
Run `safix check` before adoption and investigate unexpected values, recipients and commit history independently.
The first signature cannot tell you which changes were legitimate.

Before adding `[signing]`, run `safix fix --yes` with the decryption identities for your files.
Check the recipients first: this re-encrypts raw age files that lack a current `.audience` record for the declared readers.
Review and commit the result, including the records, before adoption.
If adoption reports missing or stale records, take the signing declaration back out, do this step and put the declaration back.
A valid signed record lets `safix check` confirm what the signer approved, not read recipient names from the age header.

For a [vault](vault.md), start with a separate Git checkout and finish moving the files before adopting signing.
In `safix.toml`, set `[vault]` with `root = "vault"` and `naming_key` set to at least 64 lowercase hexadecimal characters.
Keep that value stable: it determines the opaque paths, not who can decrypt them.
For a submodule, run `git submodule update --init --recursive` on each clone.
Run safix from the declaration repository.
Adoption and `safix sign <file>` commit statements in the vault and record the new submodule pointer in the declaration repository.
Publish vault commits before publishing anything that points to them.

## Adopt signing

Choose a dedicated SSH signing key, separate from an age decryption identity.
Use Ed25519, an OpenSSH security key, ECDSA on NIST P-256, P-384 or P-521, or RSA of at least 3072 bits.
Use the public key line without options in the declarations.
For example, add the following table and add `signing_key` to Alice's existing table, replacing the example text with her public key:

```toml
[signing]
required = true

[users.alice]
signing_key = "ssh-ed25519 REPLACE_WITH_ALICES_PUBLIC_KEY"
```

In a Nix declaration set `flake.safix.signing.required = true;` and `flake.safix.users.alice.signingKey` to the same public line.
Give at least two people unrestricted signing authority so one lost key does not force everyone to start again.
To limit Carol to the files Alice shares with the group `ops`, add the following to `[users.carol]` alongside her `signing_key`:

```toml
signing_directories = ["secrets/safix/shared/@ops,alice"]
```

Use the logical directory even in a vault, not the opaque path or the submodule name.
This permits signing files under that directory, not changing the roster or signing Alice's private files.
It does not grant decryption rights.

Commit the declarations and start with clean checkouts, including the vault if there is one.
Set `SAFIX_SIGNING_KEY` to an absolute path outside both repositories, or set `key` in `[signing]` in your own `config.toml`.
For an agent, name the public key file for a loaded key.
A hardware key may need a touch for the initial probe and each signature.

```sh
safix sign --adopt
safix trust --show
safix check
```

Read the file and entry list, then check the rules that generate, deliver and copy values.
Adoption signs the roster, the rules and each existing document, and records trust for this clone.
Share the repository identifier, roster digest and SSH fingerprints with your colleagues over a separate authenticated channel.
On another clone, run `safix trust` at a terminal and compare them, the directory limits and the recipients before accepting.
Do not accept a new identifier just because a command refuses to proceed.

## Review a change

Ordinary writes check the old document and sign the result automatically.
When a new entry goes into a file, review everyone who can read it, even if they already read other entries in that file.
The command lists the grants together and asks once, unless only the author gains access.
An unattended run cannot grant access.
For a file changed by hand, inspect the Git changes and verify the value independently before running `safix sign <file>` with its stored path relative to the document repository.
A vault submodule path such as `vault/secrets/…` also works.
Compare the declared entries with the stored entries and review changes against each signed version shown, including those from former signers.
Signing can restore an older value as a new version.
If the change was not intended, restore the file and its statement together instead.
Resolve conflicting declarations first, then run [`safix merge`](merging.md) to check both sides and sign the result.
Even with the optional driver installed, signed conflicts need `safix merge`.
Review and commit the staged merge.

## Rename an entry

Declare the new name next to the old one, with the intended holder and readers.
For example, to rename Alice's `api_token` to `service_token`, run this in a shell with `pipefail` enabled:

```sh
safix get alice api_token | safix set alice service_token
```

Only after the pipeline succeeds, change the consumers and remove the old declaration.
Run `safix check` to find the old key or file and follow its removal instructions.
Review any changed file before signing a manual edit, and use `safix prune` to remove obsolete records.
Commit the declaration changes separately.

## Change readers or signers

When editing declarations by hand, compare each changed key with its owner, then run `safix sign --roster`.
This commits the new roster and its history, not your edits to the declarations.
Commit those too before sharing the change.
`safix adduser`, `safix group` and `safix enroll` ask an unrestricted signer to review the change and commit the new roster alongside the declarations.
For these commands, `--accept-recipients` approves the recipient changes in that edit, not a change of signing authority.
For a lost key or a departure, have another unrestricted signer who will remain on the roster approve the replacement or removal.
Review each file listed under the former key and run `safix sign <file>` for each before running `safix fix`.
If you keep a private SSH key in a file, replace its matching `.pub` file at the same time.
Run `safix fix` and review who gains access to which files.
Raw age files do not reveal their previous readers, so the prompt lists everyone who will be able to read them, including anyone who already could.
In a signed project `safix fix` commits the files, statements and `.sops.yaml` together.
For a vault submodule it commits the files and statements in the vault first, then the policy and vault pointer in the declaration repository.
Review the commits with the `git log` commands it prints and check `git status` for anything left to commit.
`--yes` does not approve those grants.
Use `safix --accept-recipients fix` only when you have already reviewed the exact changes.
A removed reader may have kept a previous copy: [rotate exposed values](../concepts/threat-model.md#taking-access-away).

For `sync`, a pull or a two-way mapping can write a secret even if the two copies agreed last time.
Have your signing key ready before opening the store.
An export-only mapping needs no signing key once its destination and other settings have been approved.
For each changed value pulled from a file inside either repository, a signer must confirm at a terminal: nothing vouches for the author of that file.
`--accept-recipients` cannot make this decision and you cannot use such a file as a fallback.

If no signing key remains, independently check every file, replace the declared keys and run `safix sign --new-roster` on a clean checkout.
It starts a new repository identity, so each clone must compare the new identifier and fingerprints again.

## Stop requiring signatures

Coordinate this change with everyone who uses the project, including CI and machines with a trusted roster.
Remove the signing declaration, including each user's signing key and directory limits.
Remove `.safix/roster`, `.safix/declarations` and, if present, `.safix/rosters/`, `.safix/plans/`, `.safix/installations/` and `.safix/ancestors/` from the declaration repository.
Remove `.safix/statements/` and any `.safix/ancestors/` from the repository holding the encrypted files, not the encrypted files or their records.
With a vault, commit the vault change first, then commit the new submodule pointer with the declaration and roster removals.
Otherwise commit the changes together.
After reviewing that commit independently, remove the protected CI pin and run `safix trust --forget` at a terminal in each trusted clone.
Do not forget trust just because a checkout no longer declares signing.

## Review a declaration

Suppose someone edits a mapping to send a token to a different project.
The ciphertext has not changed, but `safix sync` now has a different destination.
Before opening the store, safix shows the old and new rule.
If the change is intentional, an unrestricted signer can approve it at the terminal.
Otherwise restore the declaration.
Piping `yes` to the command cannot approve a rule.

To review all outstanding changes together, inspect the source edits first, then run:

```sh
safix sign --declarations
safix check
```

The first command commits the approved rules in `.safix/declarations` beside the roster.
Include the declaration edits themselves when you share that commit.
The second command compares every rule, without running generators, contacting stores or asking for approval.
For a generator, review its inputs, script, options, prompts and validation, not just the name of its output.
Never put a secret in a default, command or script: the signed record and the review both show the text.

If the repository already has a roster but has never had a declaration record, `safix sign --declarations` shows every rule before asking you to sign the first record.
If this clone or the available Git history has seen a record, restore it from the commit safix names instead.
In a shallow clone, fetch the full history with `git fetch --unshallow` before deciding that the record never existed.

A command that uses only one rule asks about that rule, not about unrelated edits.
For example, changing a generator does not stop a reader from getting an existing signed value.
Adding a plain stored entry or changing a description does not require approval of a rule.
If a new generator or sync rule also gives someone access, safix shows the new readers and the rule in one question.
`--accept-recipients` cannot approve the rule.
A signer limited to a directory can still generate or rotate values there under approved rules.

If both branches changed a rule, resolve and stage the declaration source first.
Leave `.safix/declarations` for `safix merge`, which combines independent approvals and asks you to review conflicting choices.

## Builds with Nix

NixOS, nix-darwin, home-manager and System Manager check every signature while the configuration is built.
If a file, its statement or the roster does not hold, the build fails and the running values stay as they are.
Set `safix.flake` as usual; there is nothing to install on the machine, because its configuration already decides what it accepts.
A build has no memory: it cannot tell that a correctly signed file is an older one, so run `safix check` in a trusted clone before you deploy.

## Sign an installation plan

For a machine without Nix, approve where each value goes as well as who wrote it.
Run the command for the installation you use:

```sh
safix sign --machine web
safix sign --user alice
safix sign --user alice --machine studio
```

An unrestricted signer reviews the template text, ownership, permissions, service actions, identity commands and early boot settings.
After the first signature, safix shows only changes and counts unchanged entries.
Add `--full` to see the whole installation.
The approval names each source by repository path, not ciphertext digest.
Rotation and recipient changes do not change the plan unless they also change the installation.
The review copy and signature are public, so never put a secret in a template or command argument.

`safix bundle` and `safix deploy` offer the same review if needed and refuse to sign unattended.
`safix check` reports a missing first machine approval as a note, but rejects a changed, invalid or lost approval.
The first plan saves the earlier statements available in Git in `.safix/ancestors`.
After that, each change saves its predecessor so machines can check updates without Git.
Missing history blocks an update only when the machine needs that link to reach its last accepted version.
Restore missing records from Git, then rebuild the bundle.
Use `safix prune` to list and remove records no current statement or plan reaches.

Install OpenSSH with signature support on the target.
Build a bundle on a trusted workstation and transfer it to the machine.
Compare the repository identifier, roster digest, signer fingerprints, directory limits and recipients against `safix trust --show` on a trusted clone before confirming `sudo safix host trust --from ./web-bundle`.
For a personal installation, run `safix host trust --user --from ./alice-bundle` as that person.
Each installation has its own record, independent of the workstation and of any checkout on the target.

At the prompt you can install the reviewed bundle immediately.
Otherwise, use `safix host update --from DIR` or deploy over SSH after establishing trust.
If a machine already runs an unsigned installation, only that exact local generation can still boot, and only until the first signed update succeeds.
To return to unsigned updates, confirm `safix host trust --forget` locally.

## Older versions

A clone remembers each signed version by digest, separately for each branch and for detached checkouts, including across linked worktrees.
A version must be the one last seen or descend from it through signed statements, even if another branch has a higher serial.
A vault submodule follows the branch of the repository that pins it.
A detached checkout must also respect versions seen on other branches unless it is at the tip of a local branch that remembers the checked-out version.
Switching back from a newer feature branch works; a first encounter with an older version on a different branch prints a note.
The roster is stricter because an old one can restore a removed signer.
Each branch must keep its roster or advance it along a signed chain.
You can return to a known branch with an earlier roster, or switch between parallel updates signed since their shared roster by keys the newest roster still authorizes.
On an unfamiliar branch an earlier roster needs `--allow-older` and must be a known ancestor.
A parallel roster that restores a removed signer or reader is not an ancestor: merge the trusted changes instead.
The flag does not override a protected CI pin or authorize a new roster.
A sibling version cannot replace the file on your branch, even with a higher serial.
Merge both branches with `git merge`, then use `safix merge` to resolve signed files.
Use `safix --allow-older get alice api_token` for a deliberate one-off read, not to reset the record.
A shallow clone cannot count missing versions or historical statements whose parents it lacks.
Fetch the complete history with `git fetch --unshallow` before relying on this check.

## Check in CI without a decryption identity

Use a trusted binary and a full checkout.
Run `safix trust --show` in a trusted clone.
Copy its `SAFIX_TRUSTED_ROSTER` line into protected runner settings, never from the pull request.
This digest pins the repository and the exact roster, including each signer's directory limits.
The checked roster must be this one or descend from it.
Require this command to succeed:

```sh
safix check --json
```

Keep the job definition outside the contributor's control and never give it a signing key.
The check verifies every declared file and the roster without decrypting a value.
A stateless job cannot remember a later roster: a fork or an older chain starting at a still-pinned roster may pass even after a signer is removed.
Update `SAFIX_TRUSTED_ROSTER` after removing anyone, including a limited signer, or replacing a key.
Retain trusted clone state to detect rewritten history.
