# Tasks

## 1. Offering one kind at a time

- [x] 1.1 Offer each kind of identity to a sops or age child of its own, in the order `SAFIX_IDENTITY_ORDER` names, and refuse an invalid order as `safix::identity_order_invalid`.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer`.
  Done: the file identity opened a SOPS file and a raw age file without the plugin stand-in running, `SAFIX_IDENTITY_ORDER=plugin` ran it, and three invalid orders were refused.
- [x] 1.2 Export the order and the profile's identity options from home-manager with `safix.identity.order` and `safix.identity.exportToSession`.
  Recorded, not observed: no home-manager evaluation was run.
- [x] 1.3 Make `safix fix` follow the order for its `sops updatekeys` re-wrap and its `sops rotate` after a narrowing, offering the next kind only where sops exits with status 128.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer -- fix_rewraps`.
  Done: with the plugin identity ahead of the software identity, `fix --yes` re-wrapped and rotated a narrowed file one at a time and fanned out without the plugin stand-in running; `SAFIX_IDENTITY_ORDER=plugin` ran it and `fix` exited 128 naming what it offered. Status 128 is `codes.CouldNotRetrieveKey` in sops v3.13.3's `cmd/sops/codes/codes.go`, returned by decrypt, `updatekeys` and `rotate`.

## 2. Documentation

- [x] 2.1 State the order, how `fix` follows it and the mixed-file exposure in the environment reference, and add the refusal row.
- [x] 2.2 Verify `openspec validate declare-the-identity-order --strict`.
