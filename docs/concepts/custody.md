---
title: "Custody"
---

## What this page is for

This page tells you which things can hold a key, how a public recipient differs from the private identity that decrypts, and what happens when you take access away.

## Subjects

The things that can hold a key are one algebra rather than a second grant surface.
Nothing here changes anything until you declare it: a subject nothing references produces the same policy and the same files, byte for byte.

A **person** is `flake.safix.users.<u>`.
A person holds entries through `private`, through `carries` and through grants, and their custody is the same on every host they log into.

A **machine** is `flake.safix.machines.<m>`.
Its recipient is the age form of the host identity the system scope already decrypts with.
A machine holds nothing of its own (no `carries`, no `private`, no `sharedWith`), and it needs no hostname, because it is the host.
Its entries arrive in the profile that names it through [`safix.machine`](../reference/profile-options.md#safixmachine).

A **service** is `flake.safix.services.<s>`.
The machines it runs on are the whole of its recipient set, and its `user` and `group` are the account the landed file belongs to.
A service grant narrows what is declared and what is placed, not what decrypts: the host identity still opens the file.
safix derives where a unit runs from nothing, so keeping the declared set and the running unit in step is yours.

A **group** is `flake.safix.groups.<g>.members`, which may name people, machines, services or other groups.
A cycle is refused at evaluation with the participants named.
A group is what makes a membership change a re-wrap of one file rather than a move to another.

A **silo** is `flake.safix.silos.<s>.groups`, a non-overlap you can prove.
Evaluation refuses any file whose audience would reach subjects of two groups in one set, naming the file, the subjects and the declaration that forbids it.
It is deliberately not transitive over ownership: one person may own machines in two silos, and what is refused is a single file readable from both.

An **organization** is `flake.safix.organizations.<o>`.
Its `custody` holds its own recovery identities, each a key with a note, and it can own a machine, be granted a name, and be reached through `ownerOf`.
A group may not contain one, because a principal is not a member, and an organization whose custody is empty is refused everywhere it is reached.

## Recipients and identities

A **recipient** is a public key string: native age, an SSH public key, or `pgp:` followed by a full uppercase GnuPG fingerprint.
It is what a file is encrypted to, and declaring one mints nothing.

An **identity** is the private half, and it lives on the machine or in the person's hands, never in a declaration.
A profile names its identity through the options under [`safix.identity`](../reference/profile-options.md#safixidentitykeyfile).
A profile that resolves entries and names no usable identity refuses rather than establishing them.

The two halves travel separately on purpose.
Key generation belongs to the person who will hold the key: `adduser` mints nothing, and minting somebody else's identity takes an explicit flag naming what it is — see [`keygen`](../reference/cli/people-and-identities.md#keygen).

A recipient that needs a physical interaction to decrypt is refused as a person's primary recipient, because activation decrypts without a human present.
Such a key belongs among their recovery identities, where it is additive — see [Hardware keys](../guides/hardware-keys.md).

### Hybrid post-quantum recipients

A native age recipient is either X25519 (`age1…`) or hybrid post-quantum, X25519 combined with ML-KEM-768 (`age1pq1…`).
A hybrid identity is an `AGE-SECRET-KEY-PQ-1…` line, and it lives in the same identity file as X25519 identities; `identity backup age` and `identity restore` carry both.

A person's identity is hybrid by default: `safix keygen`, `safix keygen --kind age`, `safix init` and the home-manager option `safix.identity.generateKey` mint one unless asked for `--classic` or `generateKeyKind = "classic"`; see [`keygen`](../reference/cli/people-and-identities.md#keygen) for its size and the sops and age versions a reader needs.
An identity minted before this default is untouched and keeps working; [Moving to a hybrid identity](../guides/identity-backup.md#moving-to-a-hybrid-identity) replaces one.

Three kinds of recipient stay classic, because nothing hybrid exists to derive them from.
The recipient of a machine declared by its SSH host key is derived from that key by `ssh-to-age`; a machine that mints its own identity with `safix.identity.generateKey` has the kind `generateKeyKind` names, hybrid by default.
An SSH recipient is an SSH public key, which age wraps to with X25519 or RSA.
A hardware key's recipient, such as `age1yubikey1…`, is what the key's own plugin implements, except a tagged one beginning `age1tagpq1`, which is hybrid.

A sops file may name hybrid and classic recipients together, because sops wraps the data key to each recipient separately.
Such a file is only as resistant to a quantum adversary as its classic recipients, so a file shared between a hybrid person and a machine is protected against a quantum adversary only as far as the machine's classic recipient is.
A native-age file (`format = "age"`) may not mix them, because age encrypts one file to every recipient at once and refuses the mix; safix refuses it before age runs.
So a person with a hybrid identity cannot share a native-age file with a machine or with their own hardware recovery key; such a person mints a classic identity with `--classic`, or keeps those values in a SOPS format.
With `AGE_PQC_REQUIRED` set to `YES` or `ALLOW_ONLY_DECRYPT`, age refuses to encrypt to any classic recipient; see [`AGE_PQC_REQUIRED`](../reference/environment.md#age_pqc_required).

## Recovery recipients

`flake.safix.users.<u>.recoveryRecipients` lists further identities of the same person, each a `key` with a `note`.
Every file whose audience includes that person is wrapped to these as well, so the field widens what they can open and nothing else.

Leaving it empty keeps their custody independent, at a cost no later edit undoes.
With only their activation key, losing it makes their files unopenable by every party, the operator included.

An offline master key, or a token the person themselves holds, is the mitigation that keeps that independence.
An operator-held identity buys the same recoverability at the price of that operator reading everything.

Where the further holder is an organization, `flake.safix.users.<u>.escrowedTo` is the consent, and it lives in the record of the person whose files it widens.
So nothing an organization declares widens anybody's audience by itself.
The organization can then rotate a custody key in its own declaration, and one `safix fix` re-wraps every consenting person's files with no person's declaration changing.
See [Identity backup](../guides/identity-backup.md) for the mechanics of holding a second identity.

## Recovery keys

A recovery key opens the entries that name it and nothing else.
`flake.safix.recoveryKeys.<k>`, or `[recovery_keys.<k>]` in `safix.toml`, declares its recipient and a required note saying where it is kept, and an entry's `recoverableBy` names it.

It is the narrow counterpart of a recovery recipient.
A recovery recipient is one more identity of a person and opens everything that person holds; a recovery key is nobody's, and is reached one entry at a time.

A recovery key holds no entry, cannot be granted to or put in a group, installs nowhere and runs nothing, and it is never the only recipient of a file.
Its name shares the one name space of people, machines, services, groups and organizations, and no other subject may declare its recipient.

Naming one widens who can read the value.
The entry moves to a file of its own audience, because one file has one data key, and `safix check`, `safix fix` and `safix audit` print every key with every entry it opens.
Dropping one is a narrowing like any other, so the value needs replacing.

Naming one recovery key from entries on two sides of a silo set is refused.
Each file stays on its own side, so the refusal is not about a file: it is about whoever holds the key, who would read both sides.
Declare one key per side.

See [Recovery keys](../guides/recovery-keys.md).

## Delegation is not authorization

`flake.safix.organizations.<o>.managers` names the people who scaffold on the organization's behalf.
`flake.safix.users.<u>.managedBy` is the person's own statement that they are scaffolded for by it.

Neither line places a key in any audience.
A manager scaffolds and never reads by virtue of managing, so the generated policy is byte-identical to what it was before either line existed.

Where both halves are declared, `safix enroll`, `safix group` and `safix rotation` accept that organization's managers and refuse anybody else, naming the delegation and the person who ran the command.
The acting identity is the one the commit will carry, as the repository resolves `user.name` and `user.email`, and no flag names somebody else.

The tree is the authorization.
Anyone who can commit can edit these declarations by hand, and evaluation refuses structure rather than people.
What delegation buys you is a reviewable record of who scaffolds for whom, not a permission check.

## The revocation rule

An encrypted document has one data key, wrapped once per recipient, so everyone the file names can read all of it.

Narrowing an audience therefore aligns future ciphertext with the new audience, and it does not take back what an old recipient already read.
They have seen the values in every file they could open.

The remedy is to mint a new value: `safix set` or `safix edit` for a value a person types, and `safix generate --regenerate` or `safix rotate` where it has a generator.
`safix check` reports a shrunk audience as the narrowing it is and names rotation as the remedy.
`safix fix` aligns ciphertext with policy and is explicitly not that remedy.

A new value revokes only if it is not encrypted under a data key the old recipient holds.
sops keeps a file's data key when it re-wraps the file and when it writes into it, and an old recipient can unwrap that key from any commit that named them.
So `safix fix` gives a file it takes a recipient out of a new data key, and every safix command that writes a new value into an existing SOPS file gives that file a new data key as it writes.
Up to 0.6.0 neither did, and a value minted into a narrowed file stayed readable by whoever had left it; [the threat model](threat-model.md#the-exposure-in-060-and-earlier) says what to do about a removal made then.

Every narrowing is the same shape: removing a grant, a person leaving a group, a machine leaving a service, a change of owner, a withdrawn escrow consent, a recovery key no longer named.
Each re-wraps files and none of them unreads a value.

[After removing access](../guides/after-removing-access.md) walks the sequence, and [Rotating secrets](../guides/rotating-secrets.md) covers doing it on a schedule.
