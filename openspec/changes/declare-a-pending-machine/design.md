# Design

## The state is a field beside the null recipient

A machine with a null recipient is already declarable, and a grant to one is refused.
`pending = true` is what turns that refusal into a statement: the recipient is missing on purpose, and is coming.
Accepting a null recipient alone would let a forgotten one through as if it were meant, and a file would silently miss a reader.
Declaring both is refused, so the field cannot outlive the state it names.

## Nothing stands in for the recipient

The audience of a file still names the machine, so the file has the path it will keep, and enrolment is a re-wrap by `safix fix` rather than a move.
The recipients of the file are those of the other members.
The projection carries `pending` on such an audience, and on the machine's record, only where it is set; every other projection is unchanged.

## A file only a pending machine could read cannot be declared

Every entry has a holder, who is always in its audience, and evaluation refuses a holder with no recipient.
So a file always has a reader, and a value can be set before the host first boots.
For a holder with no recipient whose entry is granted to a pending machine, that refusal names the machine and the remedy, and `set`, `generate` and `rotate` fail on it as on any declaration that does not resolve.

## The refusal is the installer's

The manifest of a pending machine names it, and `safix install` refuses on that field before it validates a path, mounts a store or reads a document.
One place serves the activation script, the unit, the launchd job, Finix and home-manager.
The shell check of the identity is left out for a pending machine, because a missing identity is one of the things the refusal reports.
An installer that predates the field refuses it as unknown.

The recipient is derived from the private half the profile names, so what is printed is what the host decrypts with.
It is printed on a line of its own ahead of the refusal, because the refusal is wrapped at 80 columns and a hybrid recipient is about 2,000 characters.

The manifest is held to its schema at build and not to its documents, which may not exist yet.

## The phases a host cannot start without are refused

A missing password file or disk key makes the host unreachable, and an installer that refuses keeps the boot loader from being installed, so entries of the `users`, `initrd` and `bootloader` phases are refused at evaluation.
The activation phase is allowed: its installer refuses as the others do, and a step that reads the value finds no file.

## What a dependent service does

A unit with `Requires=` and `After=` on the installer unit is not started when the installer refuses.
A unit with `Wants=`, or with none, starts and finds no file; safix does not add dependencies to units it does not own.
In the activation-script form there is no unit to require, so the guide asks a new host for `useSystemdActivation`.

## Cost to a repository without a pending machine

`check` reads the subject records only when some subject has no recipient at all, so other repositories pay no further evaluation.
