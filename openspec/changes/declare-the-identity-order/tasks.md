# Tasks

## 1. Offering one kind at a time

- [x] 1.1 Offer each kind of identity to a sops or age child of its own, in the order `SAFIX_IDENTITY_ORDER` names, and refuse an invalid order as `safix::identity_order_invalid`.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer`.
  Done: the file identity opened a SOPS file and a raw age file without the plugin stand-in running, `SAFIX_IDENTITY_ORDER=plugin` ran it, and three invalid orders were refused.
- [x] 1.2 Export the order and the profile's identity options from home-manager with `safix.identity.order` and `safix.identity.exportToSession`.
  Recorded, not observed: no home-manager evaluation was run.

## 2. Documentation

- [x] 2.1 State the order, the `fix` exception and the mixed-file exposure in the environment reference, and add the refusal row.
- [x] 2.2 Verify `openspec validate declare-the-identity-order --strict`.
