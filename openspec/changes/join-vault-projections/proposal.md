# Proposal

## Why

With a vault declared, `flake.safix.lib.placements` and `flake.safix.lib.governedFiles` name each document by its opaque name, and `flake.safix.lib.audiences` named it by the readable one.
The command looks a document's audience up by the name its placement gives, so it found none.
Over a real two-repository vault in 0.7.0, `set`, `generate`, `rotate`, `fix`, `enroll` and `migrate` each refused with `safix::no_audience_for_file`, and `check` reported a document wrapped to the wrong recipients as `safix::check::ungovernable_extra` instead of `safix::check::recipient_drift`.

Two further names went wrong once documents could be written.
The key a shared entry has depends on the document it is in, and `check` looked for a revoked copy under the key of the document the entry is placed in, so it never found one in a vault.
`fix` refused to move a document into a vault while any name declared in it held no value.

The integration tests did not see this, because the projections they hand the command were written by hand on both sides of the join.

## What Changes

- `flake.safix.lib.audiences` is keyed by the vault's own document names when a vault is declared, with `dir` the vault's bucket and a new `sharedKeys`, the key each shared entry would have in that document.
  With no vault declared every projection is unchanged, byte for byte.
- `check` finds a copy of a shared entry left in another vault document and reports the revocation or migration it reports without a vault.
- A governed file with no audience of its own takes its directory's audience only where every file declared in that directory has that one audience.
- `fix` moves a document with the values it holds and leaves out the declared names that hold none.
- `fix` refuses to move a document holding a value no declaration claims, which it dropped from the working tree before.
- `fix` moves into a vault document that already exists what it lacks, where it left the readable one behind for good, and refuses a name that holds another value there.
- `enroll` commits the audience records its re-wrap writes for raw age files, which it left uncommitted.
- The guide gives the procedure that rotates the naming key, in place of the claim that `fix` alone does it.
- The test harness projects a vault as the modules do, and one committed evaluation is compared with both.
- A check runs the packaged command through the life of a vault over projections the modules evaluate.

An existing vault needs no migration: no file, key or record in it is renamed.

## Impact

- `modules/flake/safix/resolve.nix`, `modules/flake/safix/default.nix`.
- `crates/safix-core/src/model.rs`, `check.rs`, `fix.rs`.
- `crates/safix/tests/harness/mod.rs` and the vault tests.
- New checks `safix-vault-fixtures` and `safix-vault-lifecycle`.
