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

## Evidence boundaries

The shared suite interrupts the real client at its process boundary and injects read-only, disk-full and false-success responses there.
A client interrupted after accepting a write may have changed the store even when safix reports failure.
Only OpenBao compares the observed version atomically as part of the write.
Other writable targets check for intervening edits but cannot exclude a writer between the final check and the write.
For `secret-tool` 0.21.7 the input buffer stops at 8192 bytes; test the read path separately by seeding a larger item through libsecret.
The macOS fixture uses the suite's private disk-backed staging, not Linux's tmpfs.
The `safix-supported-stores` check combines the observations and rejects missing or repeated cases.

A client that accepts a write and never exits must also fail the run.
Each client gets two minutes per interactive call and five seconds per unattended call, except that an unattended KeePassXC call gets thirty seconds.
In run 53272479045, `keepassxc-cli ls` took 1.006 and 5.006 seconds with databases created for 1000 and 5000 milliseconds of key derivation respectively.
The same run showed that `pass` could wait through a sixty-second stall after accepting an insert.
On Fedora 45 without `getopt`, `pass init` and `pass show` also stalled (53271782738 and 53272147363).

## Baseline

The first Linux and macOS runs (53256980897 and 53257190197) caught pass and passage reinterpreting a password line as a field, and pass and KeePassXC reporting a write even when the client returned success without saving.
GNOME Keyring with `secret-tool` also lost the tail of a long value on Linux.
The encrypted byte envelope and EJSON setup failed in the fixture, not in the adapters.
Passage's failure stopped the first combined test before its gopass cases, so the tools now have independent tests.
The independent gopass run (53259463061) exposed the same field-like value and empty-value failures.
The packaged-client checks reuse the mode and value cases with a standalone command and the distribution's clients.
One age-dotenv mapping exercises the complete declaration path with each resolver, before the adapters receive the resolved mappings.
These are initial failures, not the final platform results.

## Evidence required

One table generated from the test run: target, case, platform and result, with no unexplained gap.
