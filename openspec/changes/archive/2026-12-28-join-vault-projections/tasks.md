# Tasks

## 1. The projections

- [x] 1.1 Key `flake.safix.lib.audiences` by the vault's document names, leaving the policy rendered from the readable ones and the projections without a vault unchanged.
- [x] 1.2 Emit the key each shared entry would have in each vault document, and look a stray copy up by it.
- [x] 1.3 Take a directory's audience only where every file in it has that audience.

## 2. The move

- [x] 2.1 Leave a name with no key in the source document out of a move, in both directions.
- [x] 2.2 Refuse a move that would drop a value nothing claims, before anything is written.
- [x] 2.5 Finish a move whose destination exists, refusing a name whose two values differ.
- [x] 2.3 Commit a raw age file's audience record with it at an enrollment.
- [x] 2.4 Document the rotation of the naming key as the two moves it takes, and walk it.

## 3. Evidence

- [x] 3.1 Project a vault in the integration harness as the modules do, and hold both to one committed evaluation.
- [x] 3.2 Run the life of a vault over evaluated projections in `safix-vault-lifecycle`.
