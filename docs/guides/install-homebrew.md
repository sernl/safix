---
title: "Install with Homebrew"
---

Use [Homebrew](https://brew.sh/) on Apple silicon or on Linux with x86_64 or ARM64.

```sh
brew tap sernl/safix https://github.com/sernl/safix
brew install sernl/safix/safix
safix --version
```

The formula installs the release archive for your machine, shell completions, age, SOPS, Git and OpenSSH, plus bubblewrap on Linux.
It verifies the download against a digest pinned in the tap.
To verify the release independently, follow [Verifying a release download](verifying-a-release.md).
On macOS the formula uses the reproducible archive, not the optional notarised ZIP.

[Write a first secret](../tutorials/first-secret-without-nix.md) as your own account.
Never run the Homebrew copy as root or put its directory on a machine service’s `PATH`.
For boot services use the [Mac machine instructions](macs-without-nix.md) or a [Linux package](install-linux-packages.md).

```sh
brew update
brew upgrade sernl/safix/safix
```

To uninstall, undo any user setup with `safix host remove --user`, then run `brew uninstall sernl/safix/safix` and `brew untap sernl/safix`.
Homebrew does not update or remove separately installed machine copies.
