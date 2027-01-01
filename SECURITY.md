# Reporting a security problem

Please report it privately through GitHub: open [a new advisory](https://github.com/sernl/safix/security/advisories/new), which only you and the maintainer can read.
Do not open a public issue for something that exposes secrets, lets someone gain access or gets a forged value accepted.

Never include a real secret, private key or decryption identity.
Useful to know are:

- the output of `safix --version`, and how you installed it;
- the operating system, and whether you use a flake or `safix.toml`;
- the steps, with throwaway keys and values;
- what you expected and what happened.

## What to expect

One person maintains safix, so no response time is promised.
The advisory is where you hear whether the report is confirmed and when a fix is ready.
Say there whether you want to be named in the changelog.
A fix is published as a new release, and its changelog says which versions are affected and what to do.

## Supported versions

Only the latest release gets fixes.
Before 1.0 there are no fixes for older versions, so upgrade to receive one.

If you want to review the code rather than report one problem, [start here](docs/concepts/security-review.md).

## What counts

[The threat model](docs/concepts/threat-model.md) says what safix protects, against whom, and what it does not.
A way around one of those protections is a security problem, and so is a statement on that page that turns out to be wrong.

Nobody outside the project has reviewed safix yet.
These parts are the newest, so reports about them are especially welcome:

- signatures on files, rules and installation plans;
- `safix host`, which installs values on machines without Nix and runs partly as root;
- the sandbox for generator scripts on Linux and macOS.

A problem in sops, age, OpenSSH or another tool safix runs belongs with that project.
If safix makes it worse, report that part here.
