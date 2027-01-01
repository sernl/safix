---
title: "Reviewing safix's security"
---

## Who this page is for

This page is a brief for somebody from outside who wants to review safix.
No outside review has happened so far: only the people who wrote the code have checked it.
Treat its tests and this documentation as claims to check.
Report what you find [privately](../../SECURITY.md).

## What to read first

1. [Threat model](threat-model.md): what is protected, against whom, and what is not.
2. [Signing secret files](../guides/signing.md), with its design in the [`signed-files` specification](../../openspec/specs/signed-files/spec.md).
3. [A Linux server without Nix](../guides/servers-without-nix.md).

safix contains no cryptography of its own.
It runs sops, age, GnuPG, `ssh-keygen` and OpenSSL, and decides what they are given and what their answers mean.
Mistakes are therefore most likely in those decisions: what is signed, what is compared, when it is checked, and where plaintext goes.

## Where a mistake costs most

The list is ordered by what an attacker would gain.
Paths are below `crates/safix-core/src`.

### Installing as root on a machine without Nix

Code: `host/`, `install.rs`, `install/`.

The attacker can send bundles, or change the repository, and wants root or a value they may not read.

- Can a bundle, a rollback, a link or a race write outside the declared places, with other owners or modes, or run a tool the administrator does not control?
- Does a machine that trusts a list of signers ever accept a bundle that is unsigned, older than the last accepted one, or meant for another machine?
- Does boot refuse a changed ciphertext, and does a failure leave the earlier generation intact?

### Signatures

Code: `signing/`, and `workspace.rs`, which decides when they are checked.

The attacker can push anything to the repository and owns no signing key, or owns the key of somebody who was removed.

- Is there a path that decrypts, delivers, syncs, generates or installs a value without verifying file, rules and list of signers first?
- Do the bytes that are checked always stay the bytes that are used?
- Can a change of readers, of a generator script, of a server address or of a plan take effect without appearing in the question asked before signing? The fields that count are listed in `signing/declarations/parts.rs`.
- Can the local record of accepted versions be made to forget, or to accept an older file as new?

### Scripts

Code: `sandbox.rs`, `sandbox/`, `generate.rs`, `service_rotation/`.

The attacker controls the output of a tool, a server's answer, or part of a declaration, and not the approved script.

- Can a script read another secret, your home directory, or the network without the grant?
- On macOS, the sandbox cannot fully contain processes a script leaves behind: is the description of that limit complete?
- Can rotation at a service lose the only value the service accepts, or keep one that should be gone?

### Merging

Code: `merge/`, `signing/merging.rs`.

- Can a merge drop a change, give a value to somebody who lost access, or sign something nobody was shown?

### Plaintext on disk, on screen and in arguments

Code: `secret.rs`, `deliver/`, `staging.rs`, `terminal.rs`.

- Is there a path on which a value reaches a disk, swap, an argument list, a log, an error message or a commit?
- Can text from a repository or a remote machine control your terminal?

## What we already know

- Somebody who runs programs as you, or root on the machine, is outside what safix protects against.
- On a Mac, macOS can page values out to swap files, which it encrypts; the [threat model](threat-model.md#installed-files-on-a-host) says where that ends.
- A project cloned for the first time is trusted on first use unless you compare the signers' fingerprints another way.
- Git hosting can hold back new commits; signatures show what is genuine, not what is newest.
- Most sync targets were tested only against stand-ins and are [marked experimental](../reference/cli/password-managers.md#the-targets-at-a-glance).

## Working with the code

`nix develop` gives you the tools, and [Contributing](../../CONTRIBUTING.md) lists the commands.

- `crates/safix/tests/signing.rs` holds the attacks against signatures that are tested so far, and is a good start for a new one.
- `.github/host-ci/` installs, updates, attacks and removes safix on throwaway machines. Do not run it on a machine you use.
- `fuzz/` has a target for each parser that reads untrusted input.
- `modules/flake/checks/signed-storage.pl` lists every place that reads a stored file directly, with the reason it may.
- [Verifying a release download](../guides/verifying-a-release.md) ties a binary to its source.

The code forbids `unsafe`.
