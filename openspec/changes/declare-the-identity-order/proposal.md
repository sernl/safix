# Proposal

## Why

safix 0.6.1 offered every identity it found to one sops child, which tries each identity against each recipient in the document's order.
A person holding a file identity and a hardware key had the card asked to touch for a file the file identity opens, and nothing let them say which identity comes first or which to leave out for a run.

## What Changes

- Each kind of identity, `file`, `plugin`, `ssh` and `pgp`, is offered by a sops or age child of its own, in that order, and the first that opens the file ends the search.
- `SAFIX_IDENTITY_ORDER` names the kinds and their order, and a kind left out is not offered; an invalid value is refused as `safix::identity_order_invalid`.
- The home-manager options `safix.identity.order` and `safix.identity.exportToSession` export the order and the profile's identity options to the login session.
- A write no offered identity opens is refused naming what was offered.
- `safix fix` re-wraps with one child offered every listed kind and only the first SSH key, because sops's `updatekeys` and `rotate` take the identities once.
- **BREAKING** `safix_core::ciphertext::Identities` gains `order`, `Identities::from_environment` returns a `Result`, and `Sops::decrypt_document_json` takes the identities.
- New public module `safix_core::offer`.

## Impact

- `crates/safix-core/src/offer.rs` (new), `ciphertext.rs`, `sops/mod.rs`, `provider/session.rs`, `provider/claim.rs`, `fix.rs`, `import.rs`, `set.rs`, `install.rs`, `migrate.rs`, `error/`.
- `modules/consume/home.nix`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`.
- `crates/safix/tests/identity_offer.rs` (new).
