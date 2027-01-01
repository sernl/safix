---
title: "safix documentation"
---

## Start here

- **Linux without Nix:** [Give a service a secret at boot](guides/servers-without-nix.md) on Debian, Ubuntu, Fedora, Arch or Alpine.
- **Mac without Nix:** [Install for the machine or one account](guides/macs-without-nix.md).
- **NixOS:** [Give Grafana a password and a generated key](tutorials/first-secret.md).
- **A project or CI job:** [Start with a `.env` file](tutorials/first-secret-without-nix.md) and give one program a token.
- **Other Nix configurations:** [System Manager](guides/system-manager.md), [nix-darwin](guides/nix-darwin.md), [home-manager](../README.md#home-manager) or [Finix](reference/profile-options.md#finix).

[Compare platforms](reference/platforms.md), [install the command](../README.md#install) or [upgrade from 0.8](guides/upgrading-to-0-9.md).
[The model](concepts/model.md) explains who holds a value and how it reaches a reader.

## Samples

Each is a complete tree under [`examples/`](../examples/README.md) that this repository evaluates or runs, and the [README](../README.md#four-ways-in) quotes them.

- [`examples/nixos/`](../examples/nixos): one NixOS host in a plain flake, with one secret read by one service.
- [`examples/nixos-dendritic/`](../examples/nixos-dendritic): the same host in a flake-parts flake where every file is a module, loaded with import-tree.
- [`examples/home-manager/`](../examples/home-manager): a person's own secret, in a standalone home-manager profile and in one inside NixOS.
- [`examples/system-manager/`](../examples/system-manager): an Ubuntu or Debian host that gives a backup service its password as a systemd credential.
- [`examples/without-nix/`](../examples/without-nix): the commands that take a `.env` file to `safix run`, with `safix.toml` and no Nix.
- [`examples/nix-darwin/`](../examples/nix-darwin): one Mac, one secret and the launchd daemon reading it, walked in [nix-darwin](guides/nix-darwin.md).

## Tutorials

- [Your first secret](tutorials/first-secret.md): a plain NixOS flake to a grafana reading a password you typed and a key safix minted, then the same values in home-manager.
- [Your first secret without Nix](tutorials/first-secret-without-nix.md): a `.env` file to values encrypted in git and handed to a process by `safix run`, with every command's output.

## Guides

- [Install on Debian, Ubuntu or Fedora](guides/install-linux-packages.md): choose a package, verify it and install SOPS.
- [Install with Homebrew](guides/install-homebrew.md): install and upgrade the command on Apple silicon or Linux.
- [Upgrading to 0.9](guides/upgrading-to-0-9.md): check declaration paths and generator tools before changing versions.
- [Onboarding an existing project](guides/onboarding-an-existing-project.md): from a plaintext `.env` to encrypted values and `safix run`, and what the dotenv reader refuses.
- [Signing secret files](guides/signing.md): reject replacements, review new recipients and set up a check without a decryption identity.
- [Merging encrypted files](guides/merging.md): resolve Git conflicts by entry, keep generated files together and optionally install a merge driver.
- [Handing secrets to a process](guides/process-delivery.md): scopes, `safix run`, `safix env` in each format, and what each way of delivering exposes.
- [Certificates and keys](guides/certificates-and-keys.md): a leaf, a chain or a private key out of one stored bundle, as PEM or DER, for a process and on a host.
- [Using safix in CI](guides/ci.md): a runner identity, a GitHub Actions job reading one scope, and a drift report with no identity.
- [Reading safix entries from secretspec](guides/secretspec.md): safix as secretspec's `safix://` provider.
- [Unattended hosts](guides/unattended-hosts.md): machine identities against human ones, derived host keys, and the GnuPG caveats.
- [A Linux server without Nix](guides/servers-without-nix.md): send a bundle over SSH, order services and install before the root filesystem mounts.
- [A Mac without Nix](guides/macs-without-nix.md): install a boot daemon or a login agent.
- [System Manager](guides/system-manager.md): installing system secrets on Linux without NixOS, ordering units and removing the stores.
- [nix-darwin](guides/nix-darwin.md): the system scope on a Mac, its tmpfs store, launchd at boot, and what holds there that does not on NixOS.
- [Inspectable recipients](guides/inspectable-recipients.md): choosing SOPS over raw age where the recipient roster has to be auditable, and what `fix --yes` authorizes.
- [After removing access](guides/after-removing-access.md): removing a member, checking what narrowed, and rotating the value.
- [Rotating secrets](guides/rotating-secrets.md): rotation policies, the `rotate` verb and the workstation timer.
- [Generators](guides/generators.md): typed generators, scripts, prompts, dependencies, multi-output values, validation and the sandbox.
- [Templates and services](guides/templates-and-services.md): handing values to a systemd service, templates, `restartUnits` and `reloadUnits`, and values needed before accounts exist.
- [Migrating from sops-nix and agenix](guides/migrating-from-sops-nix-and-agenix.md): a plan walked end to end, with recovery.
- [Hardware keys](guides/hardware-keys.md): enrolling a token, uploading it, and the proof it carries.
- [Upgrading to 0.8](guides/upgrading-to-0-8.md): from 0.7.0 in order, and which steps most repositories can skip.
- [Upgrading to 0.7](guides/upgrading-to-0-7.md): from 0.6.2 in order, with the edit or command of each step and what to expect.
- [Runbooks](guides/runbooks/index.md): procedures for exercising the nix-darwin module and hardware enrollment on real hardware, with what to observe and when to stop.
- [Verifying a release download](guides/verifying-a-release.md): the release archives, checking a checksum and a provenance attestation, and what the archives are not.
- [Identity backup](guides/identity-backup.md): minting, backing up and restoring an identity, and the independence rule.
- [Recovery keys](guides/recovery-keys.md): one more key that opens the secrets you name and nothing else, proved with that key alone.
- [Vaults](guides/vault.md): opaque names, the two roots and the commit order.
- [Syncing to password managers](guides/syncing-password-managers.md): mappings, modes, conflicts, one entry in several stores and mirrors, with a section each for clan, KeePassXC, pass, Bitwarden and 1Password and a table of the other targets.
- [Syncing with the desktop keyring](guides/secret-service.md): the Secret Service through `secret-tool`, and what it refuses.
- [Syncing with LastPass](guides/lastpass.md): both directions through `lpass`, and what the two-way companion account gives away.
- [Syncing with Proton Pass](guides/proton-pass.md): pulling an item and creating an absent one, never changing one that exists.
- [Reading from Dashlane](guides/dashlane.md), [from Bitwarden Secrets Manager](guides/bitwarden-secrets-manager.md), [from Passbolt](guides/passbolt.md) and [from Keeper](guides/keeper.md): pulls into safix alone, because none of their clients can write a value privately.
- [Syncing with a SOPS file safix does not govern](guides/sops-files.md): one value in another project's file, and who can read what you write there.
- [Syncing with an age-encrypted dotenv file](guides/age-dotenv.md): one line of a file encrypted whole, and the recipient list a write needs.
- [Syncing with gopass and passage](guides/gopass-and-passage.md): one entry of either store, and who decides who can read it.
- [Reading an EJSON file](guides/ejson.md): one value of the file into safix, and why nothing is written back.
- [Syncing with a Kubernetes Secret](guides/kubernetes.md): one key of a Secret, and what a cluster does with it.
- [Syncing with the macOS keychain](guides/macos-keychain.md): one password item through `security`, and what has not been observed.
- [Syncing with setec](guides/setec.md): a secret on a tailnet's setec server, and how its versions move.
- [Syncing to secret servers and cloud secret stores](guides/secret-servers.md): OpenBao, HashiCorp Vault, AWS Secrets Manager and Parameter Store, and what happens to a change another writer makes.
- [Syncing to Google, Azure and Scaleway secret stores](guides/cloud-secret-stores.md): one secret in Google Secret Manager, an Azure key vault or Scaleway Secret Manager.
- [Syncing to Doppler and Infisical](guides/doppler-and-infisical.md): one config or folder per target, with the value on standard input.
- [Copying a value into Fly.io app secrets](guides/fly-secrets.md): creating a secret an app does not have, and replacing one yourself.
- [Copying a value into Cloudflare Secrets Store](guides/cloudflare-secrets-store.md): creating a secret the store does not have, and replacing one yourself.
- [Staging a Cloudflare Worker's secret](guides/cloudflare-worker-secrets.md): adding a secret to a new version of one Worker, checking the version, and deploying it yourself.
- [Copying a value into Vercel environment variables](guides/vercel-environment-variables.md): creating a sensitive variable a project does not have, and which variables count as the same one.
- [Syncing with GitLab CI/CD variables](guides/gitlab-variables.md): creating a variable a project or group does not have, taking one into safix, and why none is replaced.
- [Syncing with Heroku config vars](guides/heroku-config-vars.md): both directions, and how a change is kept from replacing somebody else's.
- [Coming from secretspec providers](guides/coming-from-secretspec-providers.md): what safix offers in place of each store secretspec reaches.
- [flake-parts](guides/flake-parts.md): the flake module in a dendritic flake, built file by file from the worked example.

## Concepts

- [The model](concepts/model.md): the three questions, how an audience becomes a file, and the namespace rule.
- [Custody](concepts/custody.md): the subjects that can hold a key, groups, recipients against identities, delegation, and the revocation rule.
- [Storage layout](concepts/storage-layout.md): the three storage roots, the ignore and backup rules, and renaming a root.
- [Threat model](concepts/threat-model.md): surface by surface, where plaintext exists, for how long, and who can read it.
- [The access log](concepts/access-log.md): what a record holds, where it lives, reasons, and what the log is not.

## Reference

- [What works where](reference/platforms.md): compare repository commands, service installation, user stores and recovery.
- [CLI](reference/cli.md): one row per subcommand, the global options, and exit status. Each group of subcommands has its own page:
  - [Writing values](reference/cli/writing-values.md)
  - [Reading and delivering values](reference/cli/reading-values.md)
  - [Generating and rotating values](reference/cli/generating-and-rotating.md)
  - [Drift and convergence](reference/cli/drift-and-convergence.md)
  - [Password managers and the clan bridge](reference/cli/password-managers.md), with a table of every sync target: its tool, its modes and what was observed
  - [People and identities](reference/cli/people-and-identities.md)
  - [Migration and installation](reference/cli/migration-and-installation.md)
  - [Bundles, deployment and host management](reference/cli/hosts.md)
  - [Completions, schemas and the secretspec provider](reference/cli/tooling.md)
- [Declarations](reference/declarations.md): every option of the `flake.safix.*` namespace.
- [Declaration file](reference/declaration-file.md): `safix.toml`, the declarations a project with no Nix writes.
- [Profile options](reference/profile-options.md): every `safix.*` option at both scopes.
- [Migration plan](reference/migration-plan.md): the plan schema a migration reads.
- [Environment](reference/environment.md): the `SAFIX_*` variables, the user config, and the upstream variables safix honours.
- [Refusals](reference/refusals.md): the stable refusal codes and what each one asks for.
- [JSON output](reference/json-output.md): the documents `--json` prints, their published schemas, and what a report exposes.
