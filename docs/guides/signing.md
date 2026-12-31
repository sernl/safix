# Signing secret files and upgrading to 0.9

## Before you upgrade

Anyone who knows the public recipients can encrypt a replacement file.
A signature tells your colleagues that an authorized signer vouched for the exact ciphertext, the public outputs beside it and the records used for rotation and recipient checks.
It does not sign the programs in the repository or decide whether a value is correct.

Update the CLI, any flake input and every machine that reads the project together.
Leave signing off until all readers are ready.
Without a signing declaration, no conversion or SSH signing tool is needed.
For a signed project install OpenSSH with `ssh-keygen -Y sign` and `-Y verify` on every reader and writer.
Run `safix check` before adoption and investigate unexpected values, recipients and commit history independently.
The first signature cannot tell you which changes were legitimate.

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
Give a second person signing authority so that one lost key does not force everyone to start again.
A separate key for a timer can be restricted to particular [directories](../reference/declaration-file.md#signing).
Restricted signers cannot sign the roster.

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
Share the repository identifier and SSH fingerprints with your colleagues over a separate authenticated channel.
On another clone, run `safix trust` at a terminal and compare them before accepting.
Do not accept a new identifier just because a command refuses to proceed.

## Review a change

Ordinary writes check the old document and sign the result automatically.
For a file changed by hand, inspect the Git changes and verify the value independently before running `safix sign <file>` with its stored path relative to the document repository.
If the change was not intended, restore the file and its statement together instead.
Resolve conflicting declarations first, then run `safix merge` to check both sides and sign the result.
Review and commit the staged merge.

To add or remove signers, change a recipient or update group membership, inspect the declarations and run `safix sign --roster`.
Compare each changed key with its owner before accepting.
`safix adduser`, `safix group` and `safix enroll` ask an unrestricted signer to review the change and commit the new roster alongside the declarations.
For these commands, `--accept-recipients` approves the recipient changes in that edit, not a change of signing authority.
Run `safix fix` and review who gains access to each file.
`--yes` does not approve those grants.
Use `safix --accept-recipients fix` only when you have already reviewed the exact changes.
A removed reader may have kept a previous copy: [rotate exposed values](../concepts/threat-model.md#taking-access-away).

For `sync`, a pull or a two-way mapping can write a secret even if the two copies agreed last time.
Have your signing key ready before opening the store.
An export-only mapping needs no signing key once its destination and other settings have been approved.

Before you leave, ask another unrestricted signer who will remain on the roster to sign your removal.
If a signer loses a key, have another unrestricted signer approve the replacement.
Review files attributed to the old key before signing them again.
If no signing key remains, independently check every file, replace the declared keys and run `safix sign --new-roster` on a clean checkout.
It starts a new repository identity, so each clone must compare the new identifier and fingerprints again.
To leave signing deliberately, coordinate removal of the declarations and signatures, then run `safix trust --forget` at a terminal in each clone.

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

## Older versions

A clone remembers each signed version by digest, separately for each branch and for detached checkouts, including across linked worktrees.
A version must be the one last seen or descend from it through signed statements, even if another branch has a higher serial.
A vault submodule follows the branch of the repository that pins it.
Switching back from a newer feature branch works; a first encounter with an older version on a different branch prints a note.
The roster is stricter because an old one can restore a removed signer.
Each branch must keep its roster or advance it along a signed chain.
You can return to a known branch with an earlier roster, or switch between parallel updates signed since their shared roster by keys the newest roster still authorizes.
On an unfamiliar branch an older roster, or a parallel one that restores a removed signer or reader, needs `--allow-older` and must be a known ancestor.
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
