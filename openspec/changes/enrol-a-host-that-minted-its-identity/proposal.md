# Proposal

## Why

agenix-rekey lets a host be deployed before its real key is known by encrypting to a dummy recipient, and its generator writes placeholder values.
safix refuses a grant to a machine with no recipient (`modules/flake/safix/resolve.nix`, `noRecipientKey`), and a profile with no usable identity refuses rather than establishing one (`docs/concepts/custody.md`), so a host could not be brought up with nothing granted and enrolled later.
`safix.identity.generateKey` existed at home scope only and did not surface the recipient.

## What Changes

- `safix.identity.generateKey` is declared at every scope.
  At system scope it runs as its own activation step, outside `safix.enable`, before every installation step.
- Generating publishes `<keyFile>.pub`, mode 0444, rewritten from the private identity at every activation, and prints the recipient when it mints one.
- The bootstrap is: deploy with the machine declared and nothing granted, read `<keyFile>.pub`, declare it as the machine's recipient, grant, `safix fix`, deploy again.
  No value is encrypted to a guessed or dummy key, because nothing is granted until the real recipient is declared.
- agenix-rekey's dummy recipient and placeholder values are not built.

## Impact

- `modules/consume/{common,home,installer,darwin,finix}.nix`.
- `docs/reference/profile-options.md`, `docs/guides/unattended-hosts.md`.
