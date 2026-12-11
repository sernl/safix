# Proposal

## Why

Enrollment answers the hidden prompts of `ykman` and `age-plugin-yubikey` on a pseudo-terminal, and recognises a prompt by its shape: echo off, output on the terminal since the last answer, and a quiet polling interval.
Any line of output counted, including commentary the tool had already ended before it turned echo off.
`age-plugin-yubikey` prints its progress on lines of their own, such as `🔏 Generating certificate...`, and then asks for the PIN through a hidden prompt; the stub the enrollment tests drive does the same with `🎲 Generating key...`.
On a loaded machine the wrapper could look between the two: echo off, text on the terminal, nothing arriving.
It then wrote the PIN before anything had asked for it, and when the real prompt was drawn and echo stayed off past a polling interval, it read that prompt as a second one and refused the run as a rejected PIN.

The card had refused nothing.
The run stopped with `safix::card_pin_rejected` and the operator was told their card had turned down the PIN, which it had not.
This was seen as an intermittent failure of the enrollment tests under load, and reproduced with the generator's shape at the unit level under CPU starvation.

## What Changes

- A prompt is answered only when the line the tool has not yet ended holds non-whitespace output that arrived after the previous answer.
  Output the tool ended with a newline is commentary and does not stand in for a prompt that has not been drawn.
- Nothing else about the wrapper changes: echo must still be off, the terminal must still be quiet for a polling interval, and the bound on the number of answers is unchanged.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hardware-enrollment`: the pseudo-terminal answers a tool's prompt only once the prompt has been drawn.

## Impact

- `crates/safix-core/src/enroll/pty.rs`.
- A tool whose hidden prompt ends its line with a newline is no longer answered, and the run ends as stalled after the idle limit instead.
  Neither `ykman`'s `click` prompts nor the generator's `dialoguer` prompt end their line, and a stall submits nothing to the card.
