---
title: "Coming from secretspec providers"
---

## What this page is for

secretspec reaches a secret through one of 34 providers.
This page says, for each, what safix offers in its place: a `safix sync` target, another subcommand, or nothing, and why.
The rows follow the order of secretspec's own provider list.

A sync target keeps a safix entry and an item in the other store from drifting apart; what every target shares is in [Syncing to password managers](syncing-password-managers.md).
Each row names the modes its target serves; the tool's version, where a two-way mapping keeps its memory and what was observed of each target are in [the targets at a glance](../reference/cli/password-managers.md#the-targets-at-a-glance).
Where a row says secretspec reads through safix, the route is secretspec's `safix://` provider, described in [secretspec](secretspec.md).

A secret whose `providers` list several stores becomes an entry with a mapping in each store and a [`fallback`](../reference/declaration-file.md#fallback) naming them in order, which `safix run`, `safix env` and `safix get` read while safix holds no value; the reference says which targets may be named.
Unlike `providers`, a value safix holds always wins, and a store that cannot answer ends the run rather than being passed over.

## The providers

| secretspec provider | What safix offers |
| --- | --- |
| `keyring` | On Linux, the `secret-service` sync target, through libsecret's `secret-tool`: [Syncing with the desktop keyring](secret-service.md). On macOS, the `macos-keychain` sync target, through `security`: [Syncing with the macOS keychain](macos-keychain.md). Both in all four modes; the macOS one has never been run on a Mac. |
| `kdbx` | The `keepassxc` sync target, through `keepassxc-cli`, in all four modes, for values of one line: [Syncing to password managers](syncing-password-managers.md#keepassxc). |
| `pass` | The `pass` sync target, through `pass`, in all four modes: [Syncing to password managers](syncing-password-managers.md#pass). |
| `gopass` | The `gopass` sync target, through `gopass`, in all four modes with `username`, `url`, `notes` and `tags`: [Syncing with gopass and passage](gopass-and-passage.md). The same page covers `passage`, which secretspec has no provider for. |
| `sops` | The `sops-file` sync target, through `sops`, in all four modes: a value in a SOPS file safix does not govern, another project's or a legacy `secrets.yaml`, with the file's recipients and data key left as they are: [Syncing with a SOPS file](sops-files.md). safix's own entries are SOPS documents too, which is a different thing. |
| `age` | The `age-dotenv` sync target, through `age`: pulling needs only your identity, and the modes that write need the file's complete recipient list declared, because a write replaces it: [Syncing with an age-encrypted dotenv file](age-dotenv.md). It is a distinct store from the raw `age` format safix can keep an entry in. |
| `ejson` | The `ejson` sync target, through `ejson`, reading into safix only (`ejson-to-safix`): [Reading an EJSON file](ejson.md). The modes that write are refused, because ejson's documented way to add a value puts it in the file in the clear first. |
| `onepassword` | The `1password` sync target, through the `op` session you signed in to, in all four modes: [Syncing to password managers](syncing-password-managers.md). With `OP_SERVICE_ACCOUNT_TOKEN` set, as for secretspec's `onepassword+token`, the same target reaches the vaults the service account was granted. With a 1Password Connect server it only reads (`1password-to-safix`), because 1Password documents no `op` command that writes through one. |
| `bw` | The `bitwarden` sync target, through `bw`, in all four modes: [Syncing to password managers](syncing-password-managers.md#bitwarden). It has been run against a Vaultwarden server, and not against Bitwarden's service. |
| `bws` | The `bws` sync target, through `bws`, reading into safix only (`bws-to-safix`): [Reading from Bitwarden Secrets Manager](bitwarden-secrets-manager.md). The modes that write are refused, because `bws` takes a value only in an argument vector. |
| `lastpass` | The `lastpass` sync target, through `lpass`, in all four modes: [Syncing with LastPass](lastpass.md). |
| `dashlane` | The `dashlane` sync target, through `dcli`, reading into safix only (`dashlane-to-safix`): [Reading from Dashlane](dashlane.md). The modes that write are refused, because `dcli` cannot write. |
| `keeper` | The `keeper` sync target, through Keeper Commander rather than the Secrets Manager SDK secretspec links, reading into safix only (`keeper-to-safix`): [Reading from Keeper](keeper.md). The modes that write are refused, because Commander has no private way to take a password. |
| `protonpass` | The `protonpass` sync target, through `pass-cli`: `protonpass-to-safix` pulls, and `safix-to-protonpass` and `backup` create an absent item and refuse to change one that exists: [Syncing with Proton Pass](proton-pass.md). `two-way` is refused. |
| `passbolt` | The `passbolt` sync target, through `go-passbolt-cli`, reading into safix only (`passbolt-to-safix`): [Reading from Passbolt](passbolt.md). The modes that write are refused, because the client takes a password only in an argument vector. |
| `vault` | The `hashicorp-vault` sync target, through `vault`, in all four modes: one key of a secret in a KV version 2 engine, every write conditional on the version this run read: [Syncing to secret servers and cloud secret stores](secret-servers.md). It has been run against a stand-in only. |
| `openbao` | The `openbao` sync target, through `bao`, in all four modes, on the same terms: [Syncing to secret servers and cloud secret stores](secret-servers.md#openbao-and-hashicorp-vault). It is run against a real development server on every build. |
| `setec` | The `setec` sync target, through the `setec` command, in all four modes: [Syncing with setec](setec.md). It has been run against a stand-in only. |
| `infisical` | The `infisical` sync target, through `infisical` and a machine identity's token, in all four modes: [Syncing to Doppler and Infisical](doppler-and-infisical.md). The service itself is unobserved. |
| `doppler` | The `doppler` sync target, through `doppler`, in all four modes: [Syncing to Doppler and Infisical](doppler-and-infisical.md). The service itself is unobserved. |
| `fly` | The `fly` sync target, through `curl` and Fly's Machines API, in `backup` alone: it creates a secret an app does not have and replaces none, because Fly never returns a stored value: [Copying a value into Fly.io app secrets](fly-secrets.md). The service itself is unobserved. |
| `cloudflare` | The `cloudflare` sync target, for the account's Secrets Store, through `curl` and Cloudflare's API, in `backup` alone and for the same reason: [Copying a value into Cloudflare Secrets Store](cloudflare-secrets-store.md). A Worker's own secrets, which secretspec does not reach, have the `cloudflare-worker` target: [Staging a Cloudflare Worker's secret](cloudflare-worker-secrets.md). The service itself is unobserved. |
| `scaleway` | The `scaleway-secret-manager` sync target, through `scw`, in all four modes: [Syncing to Google, Azure and Scaleway secret stores](cloud-secret-stores.md). The service itself is unobserved. |
| `kubernetes` | The `kubernetes` sync target, through `kubectl`, in all four modes: one key of a Secret, which is secretspec's `k8s+secret`, with the Secret's other keys left as they are: [Syncing with a Kubernetes Secret](kubernetes.md). No cluster was run. `k8s+configmap` is not a target: the built-in `view` role reads it, `kubectl describe` prints it and a node writes it to disk, none of which is so for a Secret, so a secret found in one belongs in a Secret, moved once with `kubectl get` and `safix set`. |
| `awssm` | The `aws-secrets-manager` sync target, through `aws`, in all four modes: [Syncing to secret servers and cloud secret stores](secret-servers.md#aws-secrets-manager-and-parameter-store). It has been run against moto, an emulator, and not against AWS. |
| `awsps` | The `aws-parameter-store` sync target, through `aws`, in all four modes, on the same page and observed the same way. |
| `gcsm` | The `google-secret-manager` sync target, through `gcloud`, in all four modes: [Syncing to Google, Azure and Scaleway secret stores](cloud-secret-stores.md). The service itself is unobserved. |
| `akv` | The `azure-key-vault` sync target, through `az`, in all four modes, on the same page. The service itself is unobserved. |
| `aac` | Nothing of its own: `az appconfig kv set` takes a value only in an argument vector. A secret an App Configuration key refers to in Key Vault is `akv`'s, and secretspec's own `aac` provider can be used beside `safix://`. |
| `env` | `safix run` starts a command with the selected entries in its environment, and `safix env` prints them in `shell`, `dotenv`, `json` or `gha` form for another program to read. |
| `dotenv` | `safix init --from .env` declares the file's names, `safix import .env --delete-source` takes their values into custody and removes the plaintext file, and `safix env --format dotenv` prints a dotenv for a program that needs one. |
| `file` | An entry declared `as_path` is delivered by `safix run` as a file only its owner can read, on a memory-backed filesystem, removed when the command exits; on a NixOS or nix-darwin host the installer places each entry at `config.safix.secrets.<name>.path`. |
| `null` | Nothing is needed: safix is the store. A value nobody types is minted by `safix generate`. |
| `systemd-credential` | The installer places each entry at `/run/safix/<name>` by default, and a unit takes it with `LoadCredential=<id>:${config.safix.secrets.<name>.path}`: [Templates and services](templates-and-services.md). |

## Stores that have no target

People coming from other tools ask for these as well.
safix writes a store that never returns a value only where it can keep from overwriting one, and these offer no way to:

- **GitHub Actions and Dependabot secrets.**
  The one request that writes a secret creates or replaces it, whichever applies.
  Its answer does tell the two apart, 201 for a created secret and 204 for a replaced one, but by then the old value is gone.
  In a workflow, run `safix env --format gha` instead, which gives a job the entries it needs from the repository itself: [Using safix in CI](ci.md).
- **Netlify environment variables.**
  Netlify has a request that creates a variable and does not document what it answers, or does, when the name is taken.

safix also creates secrets in Vercel, which secretspec does not reach: [Copying a value into Vercel environment variables](vercel-environment-variables.md).
