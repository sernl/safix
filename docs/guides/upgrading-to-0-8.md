---
title: "Upgrading to 0.8"
---

Use this page only if your repository still runs 0.7.0.
The [full 0.8 procedure](https://github.com/sernl/safix/blob/v0.9.0/docs/guides/upgrading-to-0-8.md) includes commands, expected output and rollback steps.

If you are on an earlier release, follow [Upgrading to 0.7](upgrading-to-0-7.md) first.

## Step 1: look at the recipient policy

Do this if you accept declarations written by others.
Up to 0.7.0 a note could hold a disguised line break and so add lines to `.sops.yaml`, a recipient among them.

```console
$ safix check
$ git diff --stat -- .sops.yaml
$ grep -nE '&|^ *- age1|^ *- ssh-' .sops.yaml
```

Every anchor the last command prints should be somebody or something you declared.
If one is not, remove the note it came from, update, run `safix fix`, and replace every value of the files whose rule named it, because whoever holds that key can read what git already holds.

## Update the command and the flake together

Follow the [0.8 upgrade steps](https://github.com/sernl/safix/blob/v0.9.0/docs/guides/upgrading-to-0-8.md#step-2-update-the-flake-input-and-the-command-together).
If you use hibernation, boot loader secrets or a separate vault, read the checks for those cases before deploying.

When the repository is clean and `safix check` reports no drift, continue to [0.9](upgrading-to-0-9.md).
