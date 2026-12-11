# Proposal

## Why

The comment header at the top of the generated `.sops.yaml` had two defects, and both resolvers reproduced them so that the agreement check kept them byte-identical.

A policy with anything but directory-wildcard keyed YAML rules, or with a PGP recipient, gets a header with three passages rewritten.
The third rewrite never matched, because the passage it targets is indented in the header and the replacement searched for it unindented.
Such a policy has rules for other formats that use exact file names, yet its header still told the reader that a file placed beside a person's secrets rides the same custody, and it never said that raw `.age` rules declare recipients for the safix driver and have no verifiable roster.
The Rust resolver reproduced the miss on purpose and recorded it in a doc comment.

The header also headed its anchoring section with a phrase this project's writing rules exclude, which says nothing about what the section holds.

Changing generated text makes every consumer's committed `.sops.yaml` differ from what safix writes until they rerun `safix fix`.
0.5.0 already carries breaking changes, so both defects are fixed in one release and consumers converge in a single `safix fix`.

The `secret-consumption` Purpose names NixOS and home-manager only, while nix-darwin is a consumer too through `modules/consume/darwin.nix`.

## What Changes

- Both resolvers match the third passage as the header indents it, so a policy with other formats or a PGP recipient says that only ordinary keyed YAML uses the directory wildcard, that other documents use exact file rules, and that raw `.age` rules declare recipients for the safix driver and have no verifiable recipient roster.
  The two other rewrites of that variant are reflowed so no rewritten line runs past the header's width.
- The anchoring section's heading becomes "path rules stay anchored at both ends", and its opening line says that each end guards against a different failure.
- The doc comment recording the deliberate miss is removed, and a unit test holds that every passage either variant rewrites occurs in the header as written.
- A consumer upgrading from 0.4.0 sees `safix check` report `.sops.yaml differs from the policy … implies` with `safix fix` as the remedy, and no other verb is affected.
  One `safix fix` rewrites the header's comment lines and nothing else: every creation rule is unchanged, so no ciphertext is re-encrypted.
  This is breaking for the committed `.sops.yaml` of every 0.4.0 consumer, and for the `safix-policy-drift` check a consumer instantiates through `mkChecks`, until `safix fix` runs once.
- The `secret-consumption` Purpose names nix-darwin beside NixOS and home-manager.
  OpenSpec carries a delta Purpose only into a spec that does not exist yet, so the archive applies it as a task rather than through the delta.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `recipient-policy`: the header describes the rules the file carries, its anchoring section says what it holds, a flake consumer's header changes once, and a header-only difference converges in one `fix` without re-encryption.
- `secret-consumption`: the Purpose names nix-darwin as a consumer.

## Impact

- `modules/flake/safix/policy.nix`; `crates/safix-core/src/declaration_file/policy.rs` and `policy-header.txt`.
- `modules/flake/checks/fixture-policy.yaml`, regenerated.
- `crates/safix/tests/declaration_file.rs`: the upgrade path from the 0.4.0 header, keyed and extended.
- Every 0.4.0 consumer's committed `.sops.yaml` changes once.
