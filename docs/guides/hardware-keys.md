---
title: "Hardware keys"
---

## What you will have

This page shows you how to take one hardware key from a blank card to a proven recovery identity for a person.
At the end the card's recipient is declared, every governed file is wrapped to it, and the card has opened one of those files for real.

While the card is provisioned and its identity generated, a touch is the only thing you do by hand.

No automated check drives a real card; [Enrolling a YubiKey](runbooks/yubikey-enrollment.md) is the procedure that does, on a spare card, and says what to observe at each step.

## Before you start

Every check that needs no change to the card runs before the first change, and each refuses with its own code, leaving the card as it was.
From the first change on, the person's custody already holds every PIN and PUK the card holds.
So before the first run:

- Use `age-plugin-yubikey` 0.5.
  Any other release is refused with `safix::plugin_unsupported` before the card changes.
- On a Mac, pass `--allow-disk-staging`: safix finds no memory-backed mount there, and the run refuses before the card without the flag; see [nix-darwin](nix-darwin.md#commands-on-a-mac).
- Keep `--no-store-pin` for cards whose PIN and PUK are already set: on a card that reports its factory PIN it is refused with `safix::card_custody_declined`.

A flake that leaves `enrollHook` out runs no hook; [`flake.safix.enrollHook`](../reference/declarations.md#flakesafixenrollhook) says what one receives.
`enroll` writes nix declarations, so under a `safix.toml` it refuses with `safix::needs_nix` and tells you to record the card's recipient by hand under `[users.<name>.recovery_recipients.<anchor>]`; see [Declaration file](../reference/declaration-file.md#usersname).

## Steps

1. Connect one card and run the verb as the person it is for:

   ```console
   $ safix enroll alice
   ```

   Two connected cards are refused, naming both serials and `--serial`.

2. Touch the card when it asks.
   That happens while the age identity is generated in the first empty retired slot, under a pseudo-terminal that supplies the PIN.

3. Read what the run committed.
   The enrollment commit carries three things: the card's recipient added to that person's recovery identities, a regenerated `.sops.yaml`, and every governed file re-wrapped.
   The custody commits for the card's PIN and PUK come before it.

4. Check the proof line at the end.
   The card alone opens one governed file in the person's audience, exercising the touch.
   Whether that decryption also asks for the PIN has not been observed on a real card; if it does, the PIN is in the custody entry `card-<serial>-piv-access`.

## What the run does, in order

The card is selected and its own report read, which costs no retry.
A card that reports both its factory PIN and its factory PUK is provisioned.
A generated PIN and a distinct generated PUK are first committed to the person's custody as a pending record.
The card is then given a random management key stored on it under the PIN, the new PUK, and the new PIN.
The record is updated after the card takes the PUK and marked current after the PIN.
A run stopped between those changes leaves the pending record, and the next run finishes the card from it rather than generating new values.

Any other card is not re-provisioned.
Its PIN comes from the person's custody when custody holds a record for its serial, and otherwise from one unechoed prompt; it is never guessed.

Before the identity is generated, custody's record notes the retired slot it goes in.
A run stopped after the card made the key and before the identity file held its block leaves that note, and the next run reads the slot's identity back from the card rather than generating a second key.
For a card whose PIN your custody does not hold, the note is kept in `$XDG_STATE_HOME/safix/enroll/<serial>` instead.
A run stopped between the key and its certificate leaves a key the plugin cannot see, and the next run generates into the noted slot again; nothing was encrypted to the key it replaces.
safix leaves alone any other slot that holds a key with no certificate, which it can see only on firmware 5.3 or later.

The identity block is appended to the same file `safix keygen` appends to.
It holds no private key, because the key is on the card.

Every later write whose audience includes the card's recipient runs `age-plugin-yubikey` from `PATH`.
The packaged `safix` command appends its own plugin to the end of `PATH`, after the operator's entries, so a plugin already on your `PATH` is the one found first.
To use the packaged one, put it first, for example with `nix shell nixpkgs#age-plugin-yubikey --inputs-from <your safix input>`.
FIDO2 hmac-secret keys are not enrolled by `safix enroll`.

Where a clan is declared through [`flake.safix.bridge.clanFlake`](../reference/declarations.md#flakesafixbridgeclanflake), the recipient is registered with clan through clan's own command.
On a clan whose vars use the age backend, that `clan secrets users` registration grants no access to vars: the card's recipient has to be listed in clan's `vars.settings.recipients`, which safix does not write.
Then [`flake.safix.enrollHook`](../reference/declarations.md#flakesafixenrollhook) receives the person, the serial and the recipient.

The generated PIN and PUK are stored as that person's own secret, `card-<serial>-piv-access`, before the card takes them.
`--mirror-to-store` writes them to the password store as well.

In the repository, everything the verb does is additive.
A recipient is appended, an identity block is appended, a name is declared.
A backup key is the same verb run again: each card gets its own identity and its own recipient, and neither run knows about the other.

An enrollment whose proof has not passed reports itself incomplete and exits non-zero.
Nothing is undone, because every step was additive.

Running the verb again against a card the committed declaration names is refused with `safix::card_already_enrolled` before anything changes.
The refusal prints the two commands that repeat only the proof: the card's stub written to `card-only.txt`, and `SOPS_AGE_KEY_FILE=card-only.txt sops -d <file>`.
`--slot <n>` asks for an additional identity on the same card, in an empty retired slot, declared beside the first.
A run whose declaration commit did not land is not refused: the next run commits it without generating again.

## Why the card is a recovery identity and not the primary one

A card needs a touch, and activation decrypts with nobody present.
So the card's recipient goes into that person's recovery identities, where it widens what they can open and changes nothing about how a host decrypts.

The primary [`flake.safix.users.<name>.recipient`](../reference/declarations.md#flakesafixusersnamerecipient) stays software-only for the same reason.
A recipient that needs physical interaction is refused for that field.

See [Unattended hosts](unattended-hosts.md) for the other half of that split, and [Identity backup](identity-backup.md) for keeping the software identity recoverable.

## Seeding a machine instead of a person

`safix enroll` provisions people.
A machine's own key is `safix upload`, which writes an operator-held private half to a pre-seed tree or to the host itself before its first activation.
That is covered in [Unattended hosts](unattended-hosts.md).

## What is refused, and why

No OTP slot is written under any flag.
A programmed challenge-response slot is what opens a password database, and the database keeps no record of the secret it was built with, so writing that slot ends it permanently.

Reading such a slot to answer a database's own unlock challenge is a different operation, and that belongs to the sync verb — see [Syncing to password managers](syncing-password-managers.md).

`--touch-policy never` is refused.
The touch is the property a card is for.

A run with no terminal is refused before the card is touched: somebody has to touch it, and somebody has to be told when.

No credential the verb generates reaches an argument vector or an environment variable.
The card tool's credential options are omitted so that it prompts, and the prompts are answered on a pseudo-terminal.
Each card tool runs in a session of its own whose controlling terminal is that pseudo-terminal, so a prompt it makes on `/dev/tty`, as `ykman` does, never reaches your terminal.
The management key is stored nowhere, because PIN possession is management possession.

A tree holding raw-age files needs `--trust-declared-recipients` before any card is selected.
That flag authorizes the declared audience; it cannot prove which recipients the opaque ciphertext held — see [Inspectable recipients](inspectable-recipients.md).

## What can go wrong

- `safix::no_card_connected` and `safix::cards_ambiguous` — no card, or two.
  The second names both serials.
- `safix::ykman_unavailable` and `safix::pcscd_unavailable` — the card tooling or the smartcard daemon is not reachable.
- `safix::card_command_failed` — `ykman` refused an operation; its own message follows the refusal.
- `safix::card_pin_rejected` — the card refused the PIN, which spent one of its three retries; nothing further was submitted.
- `safix::plugin_failed` — `age-plugin-yubikey` exited non-zero for another reason and nothing was appended.
- `safix::plugin_unsupported` — the plugin is not a 0.5 release; nothing on the card changed.
- `safix::card_already_enrolled` — the declaration already names the card; the refusal prints the proof-only commands.
- `safix::card_option_invalid`, `safix::card_slot_occupied`, `safix::card_slot_holds_key` — a policy or slot the plugin does not accept, a named slot that holds a key and certificate, or one that holds a key without a certificate.
- `safix::card_custody_declined` — `--no-store-pin` on a card that reports its factory PIN.
- `safix::card_record_unreadable` — custody holds a record for the card and it could not be read.
- `safix::enroll_hook_unreadable` — `enrollHook` is declared and does not evaluate; nothing on the card changed.
- `safix::plugin_stalled` — the plugin said nothing for 90 seconds, which is what a touch nobody made looks like.
- `safix::plugin_no_identity` — the plugin succeeded and printed no identity block with an `age1yubikey1` recipient.
- `safix::otp_refused` — an OTP slot was asked for.
- `safix::touch_policy_never` — `--touch-policy never` was asked for.
- `safix::no_terminal` and `safix::pty_unusable` — there is nobody to touch the card, or no pseudo-terminal to answer prompts on.
- `safix::card_session_unavailable` — a card tool could not be given its own session on that pseudo-terminal, so it was not run rather than run where its prompt would reach your terminal.
- `safix::recipients_lost` — a re-wrap would have dropped a recipient the file had before the run.
  It is refused rather than committed.
- `safix::no_file_to_prove_with` — the person's audience holds no governed file, so the proof step has nothing to open.
- `safix::hardware_recipient` — an interaction-requiring recipient was offered for the primary recipient field.
- `safix::clan_user_registration_failed` and `safix::enroll_hook_failed` — the clan registration or your hook failed after the additive steps landed.

Every code is listed in [Refusals](../reference/refusals.md).
