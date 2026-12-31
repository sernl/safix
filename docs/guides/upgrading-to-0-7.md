---
title: "Upgrading to 0.7"
---

Use this page only if your repository still runs 0.6.2.
The [full 0.7 procedure](https://github.com/sernl/safix/blob/v0.9.0/docs/guides/upgrading-to-0-7.md) includes commands, expected output and rollback steps.

If you are on a release before 0.6.2, read the entries between it and 0.6.2 in the [changelog](../../CHANGELOG.md) first; 0.6.1 asks you to run `safix fix` once and, after some removals, to replace values.

## Before upgrading

Start with a clean Git checkout and resolve any drift reported by `safix check`.
Settle two-way sync conflicts before changing versions.

## What changes

- Update the command and flake input together.
- Replace safix's `neededForUsers = true;` with `neededFor = "users";` or `needed_for_users = true` with `needed_for = "users"` in TOML.
  Delete false settings, but leave migration plans and sops-nix options alone.
- Check plugin declarations, mapping names and empty templates before deploying.
- Review automation that creates keys: new age keys are hybrid unless you request `--classic`.

Follow the [steps for your configuration](https://github.com/sernl/safix/blob/v0.9.0/docs/guides/upgrading-to-0-7.md#step-1-leave-062-in-a-settled-state), then [check the recipient policy before moving to 0.8](upgrading-to-0-8.md).
