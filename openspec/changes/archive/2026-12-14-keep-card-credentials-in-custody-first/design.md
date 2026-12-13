# Design

## The record

A custody record is the value of `card-<serial>-piv-access` in the person's own custody file, written through `set`'s committing path:

```text
PIN=<eight digits>
PUK=<eight digits>
STATE=pending|current
APPLIED=[puk] [pin]
```

`STATE=current` is written only when `APPLIED` names both.
A record with no `STATE` line, as earlier releases wrote, reads as current.
The record is committed four times on a factory card: declared, pending before the first change, after the PUK, and current after the PIN.

## Order on a factory card

1. Commit the declaration of the custody name, then the pending record.
2. `ykman piv access change-management-key --protect --generate -m <factory key> -P <factory PIN> -f`.
3. `change-puk`, then commit the record with `APPLIED=puk`.
4. `change-pin`, then commit the record as current.

The management key comes first because `ykman` sets the new key and then stores it under the PIN in a second write.
An interruption between the two loses that key; on a card that holds nothing yet, the cost is resetting an empty PIV applet.
The PUK comes before the PIN so that a run stopping between them leaves the factory PIN in force, which the next run reads from the card's own report.

## Why the management key is not held in custody

The invariant this change states is about the PIN and the PUK.
`ykman` can protect a chosen management key only when the key is passed with `-n`, which puts it in an argument vector, and argument vectors carry no credential in this codebase.
Its `--generate` makes the key on the card under the PIN, so the PIN, which custody holds, is how the key is held.
This is a deliberate narrowing of "custody holds every credential the card holds", reported as such.

## Deciding from the card's own report

`ykman` 5.9.2's `get_piv_info` prints `WARNING: Using default PIN!`, `WARNING: Using default PUK!` and `WARNING: Using default Management key!` for each default in use, read from the card's metadata without a PIN.
Firmware before 5.3 has no such metadata and prints none, so such a card is never provisioned.
A record pending in custody is finished from its values: a value the card no longer reports as the default is taken as applied, because the run that stopped changed it.

## Re-run and resume

A card is enrolled when the declaration contains `"yubikey-<serial>"`.
`--slot <n>` asks for an additional identity, anchored `yubikey-<serial>-slot-<n>`.
A block in the identity file for the serial, in a slot the card reports occupied and with a recipient the declaration does not name, is wired rather than generated again.

## The hook

`enrollHook` is evaluated before the card is reached, and its value is used after the commit.
A flake that does not declare the attribute fails that evaluation, and the refusal names `enrollHook = null;` beside `lib` as the remedy.
Treating an absent attribute as unset would need the evaluator's attribute reader to distinguish absence from failure, which this change does not touch.

## What remains

- A run killed after the plugin generated a key and before the block was appended leaves a key in a retired slot that nothing records.
  The next run uses the next empty slot; the orphaned key holds no credential and opens nothing.
- A pending record is readable by the person's software identity, as a current one always was.
- What `ykman` 5.9.2 and plugin 0.5.1 do on a real card is read from their source and exercised against a stub, not observed on hardware; the enrollment runbook measures it.
