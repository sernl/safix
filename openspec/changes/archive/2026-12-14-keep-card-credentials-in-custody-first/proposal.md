# Proposal

## Why

`safix enroll` changed a factory card's PIN and PUK first and wrote them to the person's custody last, after the identity, the commit, clan and the hook.
A run that stopped anywhere in between left a card whose PIN and PUK existed nowhere, and the PUK is the only way back from a blocked PIN.
Several checks that need no change to the card ran only after the card had been changed: the touch and PIN policies, the slot, the hook, the person's declaration, the plugin's release and the staging root.
Factory-freshness was read from the absence of one `ykman` line, so a card whose PIN somebody had changed by hand was sent the factory PIN and PUK, spending a retry on each.
Re-running the verb on an enrolled card generated a second identity on it, although the incomplete-run report told the operator to re-run.
On `ykman` 5.9.2 the management-key step without `-m` refuses with "Management key required.", after the PIN and PUK were already changed.
This was found by reading the source and was not observed on a card.

## What Changes

- Every check that can be made without changing the card runs before the first change, and refuses with its own code: an invalid policy or slot, an unreadable hook, a missing declaration, a card already enrolled, an unsupported plugin, an occupied slot, an unreadable custody record, and `--no-store-pin` on a card that would need new access.
- Provisioning is decided from the card's own report: it changes only a PIN and a PUK the card itself reports as the factory ones.
  Any other card's PIN comes from the person's custody record, or from one hidden prompt.
- On a card that is provisioned, the generated PIN and PUK are committed to custody as a pending record before the card changes, the record is updated after the PUK, and marked current after the PIN.
- A run that finds a pending record finishes it from the values it holds and generates nothing new.
- The management key is generated on the card under the factory PIN by one `ykman` command that names the factory key, before the PUK and the PIN change.
- A card the declaration already names is refused with `safix::card_already_enrolled`, which prints the commands that repeat only the proof; `--slot` names an additional identity.
- A PIN the plugin refuses ends the run with `safix::card_pin_rejected`, at the cost of one of the card's retries.
- An identity block a stopped run appended but never wired is used, not generated again.
- Before the plugin generates, the custody record notes the slot; a run that stopped after the card made the key and before its block was appended has that slot's identity read back from the card by the next run.
- A card whose PIN custody does not hold keeps that note in `$XDG_STATE_HOME/safix/enroll/<serial>` instead.
- A run stopped between the key and its certificate is resumed by generating into the noted slot again; any other slot holding a key without a certificate, seen through `ykman piv keys info` on firmware 5.3 or later, is skipped, or refused with `safix::card_slot_holds_key` when `--slot` names it.
- Whether a card is enrolled is judged on the committed declaration, so a run whose declaration commit did not land is finished by the next run rather than refused.
- `flake.safix.enrollHook` and `flake.safix.onboardingHook` are read with `or null`: a flake that leaves a hook out runs none, and a hook that is declared and fails to evaluate is still refused.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hardware-enrollment`: each delta below says whether the code was changed to meet the spec or the spec to describe deliberate code.
  - Fresh-card provisioning (spec stated intent, code changed): the PIN of a provisioned card now comes from custody or one prompt, as the spec said; before, it always came from a prompt.
  - Custody of the PIN and PUK (code deliberate, spec changed): the spec said the password store was required and custody optional; the code holds custody by default and mirrors to the store on request, which is now the requirement.
  - One identity per card (spec extended): a re-run refuses rather than generating, and `--slot` asks for another.
  - Preflight, custody before the card, the plugin's release, a refused PIN and an absent hook are new requirements.

## Impact

- `crates/safix-core/src/enroll/{mod,card,identity,custody}.rs`, `crates/safix-core/src/error/{mod,code,prose}.rs`, `crates/safix-core/src/{nix,git}.rs`, `crates/safix/src/usage.rs`.
- `crates/safix/tests/{enrollment,delegation,vault_commit_ordering,vault_invariants}.rs`, `crates/safix/tests/support/{card-stubs,nix-stub}.rs` and `modules/flake/checks/cli.nix`.
- Eight new refusal codes, each with a row in `docs/reference/refusals.md`.
- `docs/reference/cli/people-and-identities.md`, `docs/guides/hardware-keys.md` and `docs/guides/runbooks/yubikey-enrollment.md`.
- A custody record now carries `STATE=` and `APPLIED=` lines after `PIN=` and `PUK=`, and a `GENERATING=` line while a generation is unrecorded; a record without them reads as current.
- `adduser` with a flake that does not declare `onboardingHook` now runs with no hook where it failed the evaluation before.
