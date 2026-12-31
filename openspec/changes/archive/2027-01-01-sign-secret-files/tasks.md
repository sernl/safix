# Tasks

## 1. Statements and roster

- [x] 1.1 Canonical text of a statement and of a roster, with a fuzz target for each reader.
- [x] 1.2 Sign and verify through `ssh-keygen`, with a key from the user's configuration, an agent, or a hardware key.
- [x] 1.3 The clone's record of trust, and `SAFIX_TRUSTED_ROSTER`.

## 2. Declarations

- [x] 2.1 `signing` and `signingKey` in both resolvers, held to one answer by the parity checks.
- [x] 2.2 The statement's path in every placement, opaque in a vault.
- [x] 2.3 Projections unchanged where signing is not declared.
- [x] 2.4 Sign effective declaration rules, compare them before use, and review changes and removals at a terminal.
- [x] 2.5 Check the rule record's ancestry and combine approvals during a merge.

## 3. Reading

- [x] 3.1 One function that verifies a file, called by every command that decrypts or reads a public output.
- [x] 3.2 Refusal codes, and the findings of `check` in text and JSON.
- [x] 3.3 Older versions, and `--allow-older`.

## 4. Writing

- [x] 4.1 Verify, write, sign and commit as one step in every writing command.
- [x] 4.2 The key tried before anything is asked for or minted.
- [x] 4.3 `fix`: a changed key and a gained recipient wait for a signer.
- [x] 4.4 `merge`: both sides verified, one statement written.

## 5. Verbs

- [x] 5.1 `safix sign`: adopt, one file, the roster, a new roster.
- [x] 5.2 `safix trust`: accept, show, forget.

## 6. Builds

- [x] 6.1 The manifest's build verifies each document, in every phase and on every platform.
- [x] 6.2 Evaluation refuses validation turned off.
- [x] 6.3 A VM test: a replaced file in a vault stops the switch and leaves the running values.
- [x] 6.4 A machine without Nix verifies a bundle at installation and at boot against its own record of signers.
- [x] 6.6 The plan of a machine without Nix: its statement, the difference shown before signing, and the refusal on the machine.
- [x] 6.5 Every case above in a `safix.toml` project with no `nix` command, on Linux and macOS.

## 7. Proof

- [x] 7.1 Each CLI row of the design's table as a test against real git repositories, sops, age and `ssh-keygen`.
- [x] 7.2 A list of every write and read path, held to the code, so that a new one cannot skip the check.
- [x] 7.3 Two rounds of independent review of the signing commands, with a test for each finding; the declaration rules and the checks on machines were reviewed by the maintainer only.

## 8. Documentation

- [x] 8.1 A guide to adopting, reviewing, losing a key and leaving, and the CI recipe.
- [x] 8.2 The threat model, the references, the upgrade guide and the changelog.
