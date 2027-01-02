# Design

## Context

Removing somebody takes edits in several declarations, a rewrap, and a new value for everything they could read.
Nothing records which values still need replacing, so `check` is satisfied as soon as the files are rewrapped.

## Decisions

### One reviewed command removes the person

`safix removeuser NAME [--successor NAME] [--dry-run] [--yes]` mirrors `adduser`.
Before changing anything it lists every declaration that names the person: entries they hold, grants, carried entries, groups, recovery keys, ownership of machines and services, management of other people, and signing.
It lists every value they could read, including the other values in a shared file, and how each is replaced.

Entries the person holds need `--successor`, who must be able to decrypt the result, or an explicit `--discard-entries`.
Refuse if the change would leave a value without a reader, a machine or service without a required owner, or a signed project without an unrestricted signer.
Edit the declarations, regenerate the policy and rewrap in one commit, or change nothing.
Stage edits in a private copy, compare the evaluated result against the intended changes, then publish through the recovery journal.
Publish a separate vault first and update its pointer in the outer commit.
If any declaration is computed or written in a shape the editor does not know, change nothing and list each place to edit by hand.
If the local age identity matches the person or an external identity cannot be checked without a prompt, require a separate confirmation even with `--yes`.
In a signed project use the existing review for the roster, rules and documents.
Refuse the departing login, Git author or signer.

### Replacement is tracked until it is done

Commit an exposure record with the removal: when it happened and which entries were readable.
It holds no value and no digest of one, and uses opaque names in a vault.
A write settles the removal only when safix can compare the previous value in memory and the new value differs.
The versioned stamp records the removal identifier, so a replacement on another branch cannot settle a later loss.
Concurrent changes to the exposure list conflict in Git rather than silently dropping an event.
For a credential at a service it is settled only once the previous one is retired, because until then the removed person's copy still works.
`check` fails while entries are open and names them; `list` marks them.
An ordinary key replacement for the same reader is reported, not treated as a loss, unless the operator answers yes at a terminal or runs `fix --record-key-loss`.
A missing record that was present in Git must be restored, and a shallow checkout cannot establish its absence.
`safix rotate --exposed [--yes]` replaces all that a generator can make and lists the rest with the command for each.
An entry may be settled without replacing it only by `safix rotate --accept-exposure [USER] NAME --reason TEXT`, which is committed.

Write the same record when `group remove` or `fix` narrows who can read a value, so every removal is tracked and not only whole people.

## Limits

This cannot take back a value somebody copied, or reach machines and clones they still hold.
Access to Git hosting, servers and other services is outside safix; the command ends with that reminder.

## Evidence required

- Both declaration formats, with every kind of reference above, alone and combined.
- Interrupt at each write and at the commit; the result is the old state or the new one.
- Signed projects, vaults, raw age files, shared files with unrelated values, and a person who is the only reader.
- Prove with the removed person's own key that values written afterwards do not open.
