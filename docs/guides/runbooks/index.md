---
title: "Runbooks"
---

## What is here

A runbook is a procedure a person follows on real hardware, for behaviour no automated check in this repository exercises.
Each step says what to run, what must be observed, and which observation means stop, and each runbook ends with a measurements table to fill in and a rule for what may be sent back.

Every runbook works on throwaway values in a throwaway repository, and says first what it changes and how to back out.

- [First activation on a Mac](nix-darwin-first-activation.md): the nix-darwin module activated on a real Mac, from the tmpfs store and owners through restarts, a refused restart, an installation stopped by `safix.installer.timeout`, a reboot and removal by `enable = false`.
  It also runs the integration suite and the generator isolation check on the Mac, and records whether macOS marks a downloaded release archive.
- [Enrolling a YubiKey](yubikey-enrollment.md): `safix enroll` against a spare card, from a factory reset through the proof, a second run, the refusals before the card and a wrong PIN.
  It also interrupts a run at the touch and resumes it, and enrolls under `script`, tmux and `setsid`.
