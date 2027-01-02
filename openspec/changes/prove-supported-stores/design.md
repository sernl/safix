# Design

## Context

Nine sync targets run against the real tool or server in the checks: `keepassxc`, `pass`, `gopass`, `passage`, `secret-service`, `openbao`, `sops-file`, `age-dotenv` and `ejson`.
They differ in which values, platforms and failures are covered.
The other targets stay experimental and are outside this change.

## Decisions

Hold all nine to one written standard and run it against the real tool:

- create, change, no change, absent, and both sides changed, in every mode the target serves;
- values that are empty, long, multi-line, non-ASCII, binary or end in a newline, each stored exactly or refused before anything is written;
- a locked store, a wrong password, a missing tool, an expired session, a read-only store and a full disk;
- an interruption before, during and after the other side's write, followed by the same command;
- a change made on the other side between safix's read and its write;
- a mapped item that was renamed, moved or duplicated;
- no value in any argument, environment variable, message or remaining temporary file.

Write this as one shared set of cases with a small adapter per target, not nine copies.
Fix what fails in the target.
Where the tool itself makes a case impossible, refuse clearly and document it for that target.
Prefer a safe write condition where the store offers one, such as the version check in OpenBao.

Run a target on macOS too where its tool is packaged for it.
Test `secret-service` with GNOME Keyring and with KeePassXC's own service.
Test `openbao` over TLS with a namespace, a token that cannot be renewed and a policy that denies reading.

Add `safix sync --dry-run`, which reads both sides and prints what would change, and `--due`-style scheduling by letting the existing timer run a declared `sync` after rotation.
Reading stays the only mode for `ejson`, because its tool encrypts a whole file in place and cannot state what it replaced; confirm this and describe the alternative.

Define in the reference what a supported target guarantees, and which client versions were used.

## Evidence required

One table generated from the test run: target, case, platform and result, with no unexplained gap.
