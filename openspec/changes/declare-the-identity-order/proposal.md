# Proposal

## Why

safix 0.6.1 offered every identity it found to one sops child, which tries each identity against each recipient in the document's order.
A person holding a file identity and a hardware key had the card asked to touch for a file the file identity opens, and nothing let them say which identity comes first or which to leave out for a run.

## What Changes

- Each kind of identity, `file`, `plugin`, `ssh` and `pgp`, is offered by a sops or age child of its own, in that order, and the first that opens the file ends the search.
- `SAFIX_IDENTITY_ORDER` names the kinds and their order, and a kind left out is not offered; an invalid value is refused as `safix::identity_order_invalid`.
- The home-manager options `safix.identity.order` and `safix.identity.exportToSession` export the order and the profile's identity options to the login session.
- A write no offered identity opens is refused naming what was offered.
- `safix fix` follows the order for its `sops updatekeys` re-wrap and the `sops rotate` after a narrowing, running each again with the next kind only where sops exits with status 128, which sops 3.13.3 gives when no offered identity opens the data key.
- **BREAKING** `safix_core::sops::Sops::update_keys_command` and `Sops::rotate_command` are no longer public; they take the one attempt a run offers.
- **BREAKING** `safix_core::ciphertext::Identities` gains `order`, `Identities::from_environment` returns a `Result`, and `Sops::decrypt_document_json` takes the identities.
- New public module `safix_core::offer`.

## Impact

- `crates/safix-core/src/offer.rs` (new), `ciphertext.rs`, `sops/mod.rs`, `provider/session.rs`, `provider/claim.rs`, `fix.rs`, `import.rs`, `set.rs`, `install.rs`, `migrate.rs`, `error/`.
- `modules/consume/home.nix`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`.
- `crates/safix/tests/identity_offer.rs` (new).
