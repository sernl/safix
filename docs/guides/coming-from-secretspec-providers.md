---
title: "Coming from secretspec providers"
---

## What this page is for

secretspec reaches a secret through one of 34 providers.
This page says, for each, what safix offers in its place: a `safix sync` target, another subcommand, or nothing, and why.
The rows follow the order of secretspec's own provider list.

A sync target keeps a safix entry and an item in the other store from drifting apart; what every target shares is in [Syncing to password managers](syncing-password-managers.md).
Where a row says secretspec reads through safix, the route is secretspec's `safix://` provider, described in [secretspec](secretspec.md).

## The providers

| secretspec provider | What safix offers |
| --- | --- |
| `keyring` | On Linux, the `secret-service` sync target, through libsecret's `secret-tool`: [Syncing with the desktop keyring](secret-service.md). On macOS, the `macos-keychain` sync target, through `security`: [Syncing with the macOS keychain](macos-keychain.md). Both in all four modes. |
| `kdbx` | The `keepassxc` sync target, through `keepassxc-cli`. |
| `pass` | The `pass` sync target. |
| `gopass` | The `gopass` sync target, through `gopass`, in all four modes with `username`, `url`, `notes` and `tags`: [Syncing with gopass and passage](gopass-and-passage.md). The same page covers `passage`, which secretspec has no provider for. |
| `sops` | The `sops-file` sync target, through `sops`, in all four modes: a value in a SOPS file safix does not govern, another project's or a legacy `secrets.yaml`, with the file's recipients and data key left as they are: [Syncing with a SOPS file](sops-files.md). safix's own entries are SOPS documents too, which is a different thing. |
| `age` | The `age-dotenv` sync target, through `age`: pulling needs only your identity, and the modes that write need the file's complete recipient list declared, because a write replaces it: [Syncing with an age-encrypted dotenv file](age-dotenv.md). It is a distinct store from the raw `age` format safix can keep an entry in. |
| `ejson` | The `ejson` sync target, through `ejson`, reading into safix only (`ejson-to-safix`): [Reading an EJSON file](ejson.md). The modes that write are refused, because ejson's documented way to add a value puts it in the file in the clear first. |
| `onepassword` | |
| `bw` | The `bitwarden` sync target. |
| `bws` | |
| `lastpass` | |
| `dashlane` | |
| `keeper` | |
| `protonpass` | |
| `passbolt` | |
| `vault` | |
| `openbao` | |
| `setec` | The `setec` sync target, through the `setec` command, in all four modes: [Syncing with setec](setec.md). |
| `infisical` | |
| `doppler` | |
| `fly` | |
| `cloudflare` | |
| `scaleway` | |
| `kubernetes` | The `kubernetes` sync target, through `kubectl`, in all four modes: one key of a Secret, which is secretspec's `k8s+secret`, with the Secret's other keys left as they are: [Syncing with a Kubernetes Secret](kubernetes.md). `k8s+configmap` is not a target: a ConfigMap is not a secret store, and a secret found in one belongs in a Secret, moved once with `kubectl get` and `safix set`. |
| `awssm` | |
| `awsps` | |
| `gcsm` | |
| `akv` | |
| `aac` | |
| `env` | `safix run` starts a command with the selected entries in its environment, and `safix env` prints them in `shell`, `dotenv`, `json` or `gha` form for another program to read. |
| `dotenv` | `safix init --from .env` declares the file's names, `safix import .env --delete-source` takes their values into custody and removes the plaintext file, and `safix env --format dotenv` prints a dotenv for a program that needs one. |
| `file` | An entry declared `as_path` is delivered by `safix run` as a file only its owner can read, on a memory-backed filesystem, removed when the command exits; on a NixOS or nix-darwin host the installer places each entry at `config.safix.secrets.<name>.path`. |
| `null` | Nothing is needed: safix is the store. A value nobody types is minted by `safix generate`. |
| `systemd-credential` | The installer places each entry at `/run/safix/<name>` by default, and a unit takes it with `LoadCredential=<id>:${config.safix.secrets.<name>.path}`: [Templates and services](templates-and-services.md). |
