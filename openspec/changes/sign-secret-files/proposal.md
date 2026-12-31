# Proposal

## Why

Encrypting to a recipient needs only a public key, and every encrypted file lists its recipients.
Whoever can push to a repository can therefore replace an encrypted file with one of their own making, holding no identity at all.
With safix 0.8.0, sops 3.13.3 and throwaway keys, a file replaced this way passed `safix check` and `safix fix`, and `safix run` delivered the other party's values.

They can also restore an old version of a file, and they can add themselves to the declarations, after which the next write encrypts to them.

## What Changes

- A repository can require signatures: every encrypted file, with the public outputs and records beside it, is covered by a statement that a declared signer signed with an SSH key.
- Every command that writes one of those files signs it, and first verifies what was there, so that a substituted value is never signed along with a new one.
- Every command that reads one verifies it before decrypting, and refuses a file that is unsigned, changed, or signed by a key that is not a signer's.
- The keys of signers and recipients are themselves in a signed roster, and each clone remembers the roster it trusts outside the repository.
- A nix build of a host, home, Mac or Finix profile refuses a file whose signature does not hold.
- New verbs: `safix sign`, which adopts signing and signs what a person has reviewed, and `safix trust`, which accepts a repository's signers in a clone.
- `safix check` verifies signatures without an identity, so it can be a required CI check.

Nothing changes in a repository that does not ask for it: its files, its projections and its commands' output stay as they are.

## Impact

- `crates/safix-core`: a module for statements, roster and trust; the write and read paths in `set`, `generate`, `rotate`, `import`, `migrate`, `fix`, `merge`, `sync`, `enroll`, `group`, `prune`, `deliver`, the secretspec endpoint and `install --check-mode=document`.
- `modules/flake/safix` and `safix.toml`: `signing` and each person's `signingKey`.
- `modules/consume/common.nix`: the manifest's build verifies statements.
- A run-time dependency on `ssh-keygen` where signing is on; the packaged command pins it.
