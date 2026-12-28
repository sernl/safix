# Design

## A key is an audience element, and not a subject

An audience is a sorted list of elements and its rendering is the file's directory, so a key that joins the audience gets one file, one rule and one data key per distinct readership without a second mechanism.
It is an element without a marker, like a machine: the element stands for exactly one declared recipient.

It is kept out of the list of subject kinds.
A grant, a group, an owner and `safix group add` all accept a subject, and a recovery key is none of these; naming one there gets a refusal that says where it belongs.
Its name is still held apart from every subject's, because both render as directory names.

## Named per entry, on the entry

`recoverableBy` is a field of the entry and not of a person, a group, a host scope or a storage root.
A shared entry has one file for every carrier, so an override of one carrier's could not decide its audience.
In `safix.toml` it is inherited apart from `held_by`, `shared_with` and `carried_by`, so a profile adds or clears a key without restating custody.

## A recipient belongs to one declaration

A recovery key whose recipient is also a person's would give that person every file the key is named for, under another name.
Both resolvers refuse it, comparing SSH keys without their comments.
An SSH key and the age recipient `ssh-to-age` makes from it are one key that no comparison of public strings finds; the guide says so.

## Silos

One recovery key named from entries on two sides of a silo set puts no file across the set: each file has its own audience, and the rule about audiences has nothing to say.
Whoever holds the key reads both sides all the same, which is what a silo set exists to prevent.
It is refused with both entries named and the remedy, one key per side.
The refusal is silent while an audience itself spans the set, so one fault is one sentence.

## Values do not move by themselves

Naming or dropping a key changes an entry's file, and `safix fix` moves no value between audiences.
That contract stays: moving a value decrypts it, which `fix` does for no other change of audience.
`safix check` recognises the old file by its path, which names the audience it was written for, and prints the commands.
When a key was added the value is carried over on a pipe; when a key was dropped a new value is asked for, because the dropped key opens the old one in every commit that holds it.
With a vault declared a path names nothing and the runtime derives no opaque name, so the generic findings stand alone there.

## Proof

No new verb proves a key.
`SAFIX_IDENTITY_ORDER=file` with `SOPS_AGE_KEY_FILE` naming the key offers `safix get` that identity and no other, which is the proof the integration test runs.

## Inertness

`recoverableBy` on a placement, `recoveryKeys` beside the governed files, the header's passages and every report field exist only where a key is declared or named.
The declared names and notes ride on the governed files because `safix check` evaluates that attribute already; an evaluation of its own would cost every flake one more `nix eval` per check.
`safix audit` reads the placements alone and so prints no note.
