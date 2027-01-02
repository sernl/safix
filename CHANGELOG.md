# Changelog

All notable changes to this project are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning policy

Before 1.0, a breaking change to the command, declarations, Nix options or `safix-core` API requires a minor release.
From 1.0, the [compatibility policy](docs/reference/compatibility.md) covers projects, commands, automation, stored files, migration plans and installations.
It does not cover the Rust API.

## [Unreleased]

### Added

- `safix add` declares a secret and stores or generates its first value in TOML or Nix.
  Run it without a name on a terminal for guided setup.
- `safix removeuser` transfers or discards held entries and removes access in one reviewed change.
  `check` and `list` show which values a former reader might still know, including after `group remove` or `fix`.
  `safix rotate --exposed` replaces generated values and lists the rest.
  `fix --record-key-loss` also marks values when a reader replaces a lost or compromised key.
  In signed projects `check` reports changes to the unsigned exposure list, including who claimed to accept an exposure.
- `safix rotate --deploy` updates outgoing copies and standalone machines, checks installations and can retire a previous credential after a declared delay.
  Add `--push` to push the branch to its upstream after a successful run.
- Rotation policies can warn before a deadline and entries can name an external expiry date.
  Scheduled runs can notify a local program of failures or manual work.
  On Alpine with OpenRC, `host setup --user --rotate DIR` registers a daily cron job.
- Compare machines with `safix deploy --status`, skip current installations with `--changed` and restore the previous generation on service failure with `--rollback-on-failure`.
- Publish signed per-machine directories with `safix bundle --all` and fetch them on a timer with `safix host setup --fetch`.
  Inspect installation and update evidence with `safix host status --json`.
- Seal a dedicated early boot identity to a Linux TPM with `safix host seal-initrd`.
  Select it with `safix.initrd.identity.sealedFrom` on NixOS or `host setup --sealed-initrd-identity` on Debian and Ubuntu.
  Check the grants with `safix check` and inspect installed kernel images with `safix host status`.
- Enable `safix.updates` on NixOS, System Manager or nix-darwin to receive signed service values over SSH or HTTPS without a rebuild.
- `safix sync --dry-run` previews changes without updating either side or recording agreement.

### Changed

- Sync refuses detected intervening edits and values that would read back differently, including passwords that look like pass fields and Secret Service writes over 8192 bytes.
- OpenBao and HashiCorp Vault refuse `BAO_SKIP_VERIFY` or `VAULT_SKIP_VERIFY` when it would disable certificate checks.
- `safix rotate --retire` reports consumer status and asks before retiring on a terminal.
  Use `--yes` to skip the question or `--offline` to skip SSH.
  Non-interactive calls still proceed without asking.
- Bitwarden audit and sync no longer list every item to find unmapped ones.
  This avoids asking the client for every password.
  The JSON reports keep the empty `lingering` array and mark it `lingering_checked: false`.
- Experimental 1Password sync now refuses edits to unmarked Logins unless the mapping accepts possible passkey loss.
  Earlier help incorrectly promised that a JSON edit preserved passkeys.
  Prefer a dedicated item without a passkey.
- Both experimental targets now refuse a blank password before sending it to the client.
  Restore a nonempty value on the authoritative side and audit before syncing again.
- Bitwarden and 1Password check the client's revision before an edit and read back writes.
  If a write cannot be confirmed, audit the store before retrying.
- 1Password looks up existing items by ID, reuses one listing per vault and stops sending requests when the service reports a limit.
  Wait for the reset shown by `op service-account ratelimit` before retrying.

### Fixed

- In signed projects on 0.10.0 and 0.10.1, reading a secret after an interrupted service rotation could make safix refuse the restored version as older.
  If you already see this refusal, [review the restored version before signing it](docs/guides/upgrading-to-0-11.md#a-rotation-was-interrupted-in-010).
- In 0.10.1 `pass` could read a password's last lines as fields, and `pass`, `age-dotenv`, `sops-file` and `secret-service` could read an empty value as absent after a successful sync.
  `gopass` and `passage` could report the problem after writing, and a failed Secret Service write could leave only the first 8192 bytes.
  Run `safix audit` before syncing again and [check the affected mappings](docs/guides/upgrading-to-0-11.md#check-values-synced-by-010).
- A silent store program or an unanswered prompt could leave sync waiting indefinitely.
  Safix now bounds each call to the nine supported stores, Bitwarden and 1Password, stops contacting a store after a timeout and warns when a write may have gone through.
  See [wait times and recovery](docs/reference/cli/password-managers.md#what-support-covers).

## [0.10.1] — 2027-01-02

The command behaves as in 0.10.0.

### Fixed

- Switching off safix on NixOS, or with home-manager on Linux, could remove the secrets while other services were still stopping.
  A service that reads its secret on the way down could then fail to stop cleanly.
  The cleanup now waits up to a minute for them, and removes the secrets in any case.
- The notes for 0.9.0 said that independent review had covered the signing commands.
  That review was internal: nobody outside the project has reviewed safix yet.
  The notes and [`SECURITY.md`](SECURITY.md) now say so, and [a brief](docs/concepts/security-review.md) is ready for an outside reviewer.

## [0.10.0] — 2027-01-01

The last release with new features before 1.0.
Upgrading from 0.9 needs no change to a project or a machine.
Upgrade every reader, CI and timers included, before you use service rotation: 0.9 does not know its records.

### Added

- `safix rotate` can change a generated credential at its service, verify it and resume interrupted changes.
  With two valid credentials, deploy first and run `safix rotate --retire` when every client has switched.
  With one password, the timer starts a change only if you set `unattended = true`.
  `safix rotate --abandon` discards a pending candidate only when the service accepts just the old credential.
- [Deploy several servers over SSH](docs/guides/servers-without-nix.md#deploy-three-servers) with one plan review, a first installation on its own, bounded parallel transfers and an offline preview.
- [Debian and RPM packages](docs/guides/install-linux-packages.md) for both Linux architectures and a [Homebrew tap](docs/guides/install-homebrew.md) for Linux and Apple silicon.
- Releases can carry a separate [notarised macOS download](docs/guides/verifying-a-release.md) without changing the reproducible archive.
- [A brief for outside security reviewers](docs/concepts/security-review.md), ordered by what a mistake would cost.
- The [compatibility policy](docs/reference/compatibility.md) explains which versions can share a project or exchange bundles and how to upgrade a team.

### Changed

- Help starts with everyday commands, and running `safix` alone suggests a next step.
- [Store and share your first secret](docs/tutorials/start.md) covers Linux and macOS.
- In a repository without `safix.toml` or `flake.nix`, commands suggest `safix init` instead of showing an evaluation error from Nix.
- Creating a SOPS file without project rules now directs you to `safix fix` instead of searching a parent directory.
- [Sync target coverage](docs/reference/cli/password-managers.md#the-targets-at-a-glance), guides and `safix sync --help` identify experimental targets.

### Fixed

- Interrupting a write could leave a plaintext editor buffer, generator input or key in a `safix-stage-*` directory under the staging location.
  Cleanup now waits for writers to finish and refuses new writes after an interrupt.
- Interrupting `safix merge` could leave encrypted candidates in `.safix-merge-*` in the checkout.
- Safix now refuses unfamiliar generator, raw age audience, agreement and installation records instead of ignoring or replacing them.
  Upgrade the reader before using a newer writer.
- A machine that receives an unsupported bundle version reports `safix::bundle_version_unknown`.

## [0.9.1] — 2027-01-01

### Added

- [`SECURITY.md`](SECURITY.md) says how to report a security problem privately and which versions get fixes.

### Fixed

- In a signed project on a Mac, creating a SOPS file or running `safix fix` failed with "no matching creation rules found", because macOS keeps its temporary folder behind a link.
  Nothing was changed when it failed.
  The same happened on Linux where `TMPDIR` named a link.
- `safix host` and `safix deploy` wait up to two minutes for another installation on the same machine.
  In 0.9.0 a command could stop with "cannot lock host state" when the service started at the same moment, as happens on a Mac right after `safix host setup --from`.
  The values in force were not affected.

## [0.9.0] — 2027-01-01

Upgrading is one page: [upgrading to 0.9](docs/guides/upgrading-to-0-9.md).

### Breaking changes

- The standalone binary runs `command` and `x509_identity` in `safix.toml` with local tools even if `nix` is installed.
  Install Bash, basic Unix utilities, bubblewrap on Linux and OpenSSL 3 or 4 for `x509_identity`, or use the Nix package, which includes them.
- Both readers refuse a symbolic link in `safix.toml` or any component of an `extends` path below the repository root.
  Use a regular declaration file and write the real path in `extends`.

### Added

- `safix bundle` and `safix deploy` now take [machine settings](docs/reference/declarations.md#machine-installation) from a flake as well as `safix.toml`.
  Evaluate the flake on your workstation and send a machine or user bundle to Linux or macOS without Nix.
- [Require signatures on secret files](docs/guides/signing.md) with `signing.required` in Nix or `safix.toml`.
  `safix sign --adopt` signs existing files, `safix trust` records who can sign and `safix check` verifies without a decryption identity.
  Signed projects ask before giving another reader a new entry and commit `safix fix` changes with the policy.
  Use `SAFIX_TRUSTED_ROSTER` from `safix trust --show` to pin a roster in CI.
- [Sign installation plans](docs/guides/signing.md#sign-an-installation-plan) with `safix sign --machine` or `safix sign --user`.
  On Linux and macOS without Nix, `safix host trust --from` pins the project so updates and boots verify the plan and encrypted files offline.
- [`safix merge`](docs/guides/merging.md) resolves Git conflicts by entry, verifies fresh encryption and stages the result without committing.
  It names new SOPS recipients and asks for approval before granting access.
  For a conflicted vault submodule pointer it prepares the vault merge and tells you how to record the result.
  `safix merge --setup` installs an optional merge driver for the current clone.
- `systemManagerModules.safix` installs secrets for systemd services and user creation on Debian, Ubuntu and other Linux distributions managed by System Manager.
  See the [System Manager guide](docs/guides/system-manager.md).
- `safix generate` and `safix rotate` run scripts, validations, `command` and `x509_identity` without Nix.
  The built-in resolver checks commands on `PATH` before minting and confines them with bubblewrap on Linux or `sandbox-exec` on macOS.
- `safix.toml` declares machines, services, groups, organizations, silo sets, personal host and tag overrides, machine installations, scripts, hooks, vaults, extra governed files and group mirrors.
  Use `shared_with` to grant an entry to any subject.
  Both resolvers read these tables, which older releases refused.
- `safix migrate plan` writes machine and group grants, paths and supported sops-nix templates in `declarations.toml`.
- `adduser`, `enroll`, `group add|remove` and `rotation set|unset` edit `safix.toml` and commit it with the regenerated policy.
  `upload` reads the machine's recipient from either form of declaration.
- Flakes and `mkVault` projects that set `declarationFile` expose `safix.lib.declarationSources` so the editing commands can distinguish a file declaration from a nix definition.
- `safix bundle`, `safix deploy` and `safix host` install encrypted bundles without Nix, at boot or login, with rollback.
  On SELinux systems, the machine installer applies the local file-context policy before making a new generation available.
  See [Linux servers](docs/guides/servers-without-nix.md) and [Macs](docs/guides/macs-without-nix.md).
- Home-manager schedules rotation on macOS with a launchd agent.
  Generators and file delivery can use the account's private tmpfs on a Mac without accepting disk staging.
  Both home-manager and `safix host setup --rotate` check scheduled generators before enabling the job.
- Without Nix, use a Git submodule or a nested clone for the vault.
  Safix records changes to a submodule separately and `safix check` reports a different checkout.

### Security

- Two rounds of internal review covered the signing commands, and their findings are fixed.
  No outside review has taken place.
  The signed record of declaration rules and the signature checks on machines without Nix were reviewed only by the maintainer.
- Safix disables ordinary core files for itself and its tools, but restores your limit for a command started with `safix run`.
  [Crash collectors](docs/concepts/threat-model.md#hibernation-and-copies-of-memory) may still save memory.
- On macOS, safix ends a generator's process group when the script or validation finishes, fails or is interrupted.

### Fixed

- `safix.installer.keepGenerations = 0` now retains all generations instead of just the newest.
  Old values stay in the runtime store until reboot or removal.
- Switching off safix on NixOS or home-manager removes recorded copies, links and generations without deleting the original identity.
  Disable the module and switch before removing its import.
- `safix group remove` removes repeated names and refuses to delete another member on the same line of a multiline Nix list.
- `safix rotation unset` keeps the entry when the rotation setting was its only field in `safix.toml`.
- Without Nix, `safix set` warns when a pending machine cannot yet read the value, and `safix check` names its TOML declaration.
- On macOS a generator can write its outputs when its staging directory is reached through a symbolic link such as `/tmp`.
- A system without a `keys` group now uses root's group for store directories rather than `nogroup`.
- `safix check` and commands that read an unmerged document now name the file and point to `safix merge`.
- Evaluating a profile resolved every declaration again for each name its person holds, and since 0.7.0 twice for each, so a home-manager profile of a person with several hundred names took 46 seconds of processor time to evaluate where it now takes 13.
  The declarations are resolved once for each profile, and what a profile installs is unchanged.

## [0.8.0] — 2026-12-28

These changes repair writing into a vault, which no 0.7.0 command could do, and close a way for a note to add a recipient nobody reviewed.
They add recovery keys, values asked for when a command starts, values read from a mapped store while safix holds none, certificates and keys in the form a program reads, hosts declared before they have a key, values for the boot loader, and four sync targets.
`Cargo.toml` reads `0.8.0`.
[Upgrading to 0.8](docs/guides/upgrading-to-0-8.md) gives the steps in order.

**Breaking** (nix surface): a destination in `boot.initrd.secrets` under the link of a safix store, such as `/run/safix/…`, is refused at evaluation; `boot.initrd.network.ssh.hostKeys` naming a safix path as a string makes one.
The initrd's copy stays in `/run` after the boot, where the installer refuses to replace it, so such a host stopped installing after its first reboot.
Give the file a path of its own in the initrd, as [the boot loader section](docs/guides/templates-and-services.md) shows.
**Breaking** (nix surface, `safix.toml`): a note that holds a carriage return, another Unicode line break or a control character other than a line feed or a tab is refused, and so is a storage root holding any of these.
Retype the note; the first item under Security says why.
**Breaking** (nix surface): `gitlab`, `heroku`, `vercel` and `cloudflare-worker` are reserved, so a mapping with one of these names is refused.
Rename the mapping.
**Breaking** (nix surface): with a vault declared, `flake.safix.lib.audiences` is keyed by the opaque names of the vault's documents, as `placements` is, and its rows carry `sharedKeys`.
Read it by the file name `placements` gives.
**Breaking** (command): `safix fix` refuses with `safix::vault_relocation_unclaimed` to move a document into or out of a vault while it holds a value no declaration claims, where it left that value out of the moved document.
Declare the value or delete it, as the refusal names each.
It refuses with `safix::vault_relocation_conflict` where a name holds one value in the repository and another in the vault, where it left the readable copy behind and said nothing; delete the one that is wrong.
**Breaking** (nix surface, `safix.toml`): a `<target>-to-safix` or `two-way` mapping onto a public output of a generator is refused at evaluation, clan mappings included, because a pull stored an encrypted copy nothing reads and left the public file as it was.
Use `safix-to-<target>` or `backup`.
**Breaking** (command): `safix set`, `edit`, `import` and `migrate` refuse a public output with `safix::public_not_editable`; `set` stored an encrypted copy nothing reads and reported success, and `import` and `migrate` refused with other codes.
Run the `safix generate` command the refusal names.
**Breaking** (command): `safix check` fails with `safix::check::unclaimed_value` where such a copy is left.
Run the command it prints, which removes the copy.
**Breaking** (`safix-core`): `Code` gains 20 variants, `install::Phase` gains `Bootloader` and `model::TypedKind` gains `Pkcs12Keystore` and `ReencodedPrivateKey`.
Public fields are added to `Placement`, `Audience`, `GovernedFiles`, `ContractEntry`, `install`'s manifest types, `access::log::Record` and `Error::ValueMissing`, so code that builds one names them.

### Security

- Look in `.sops.yaml` for a recipient or an anchor you did not declare, if you accept declarations from others.
  A note is written into that file as a comment, and a carriage return, NEL or a Unicode line or paragraph separator inside one ends the comment for sops, so what followed was read as policy; sops 3.13.3 was seen encrypting to a recipient added this way.
  It affects `recipient_note` in `safix.toml`, the notes of recovery recipients, and in nix the custody notes of machines and organizations, up to 0.7.0.
  Such a note is now refused by both forms of declaration, and the policy is not rendered with one.
- A host that hibernates writes what is in memory to its resume device, the installed values among it, and the documentation said they never reach a disk or swap.
  Set `security.protectKernelImage = true`, or encrypt the resume device with a key that is not on the disk.
  A NixOS host that can hibernate to an unencrypted device while safix installs a value now gets a warning at evaluation, which `safix.installer.acceptHibernation` silences; [the threat model](docs/concepts/threat-model.md) covers it, with snapshots and crash dumps.
- `safix sync kubernetes` could overwrite a change made between its read and its write.
  Its patch now carries the version it read, and a Secret that changed, appeared or disappeared meanwhile is refused with `safix::store_moved`.
  The real `kubectl` sends it; a real cluster refusing it was not observed.
- Names, descriptions and notes from a repository no longer send escape sequences to your terminal through safix's questions, reports and refusals; they are spelled out.

### Added

#### Recovery keys

- `flake.safix.recoveryKeys.<name>`, or `[recovery_keys.<name>]` in `safix.toml`, declares a key kept away from everyday use, with a note saying where.
  An entry's `recoverableBy` or `recoverable_by` lets that key open the entry, and it opens nothing else.
  `safix check`, `fix` and `audit` list what each key opens, and [the guide](docs/guides/recovery-keys.md) has the steps to prove one.

#### Values for a command

- `prompt = true` on an entry has `safix run` ask for a missing value, store it and commit it; `prompt = { type, description }` in `safix.toml` chooses how it is asked.
- `stored = false` declares a value nothing stores: `safix run` asks for it each time, hands it to the command and forgets it.
- `safix run --ask-missing` asks for missing values for one run and stores none.
- `fallback` on an entry names mapped stores that `safix run`, `env` and `get` read a value from while safix holds none.
  A stored value always wins, the next store is asked only when one says the item does not exist, and nothing read this way is stored.
  A server the repository names is contacted only when your own environment names the same one, in `BAO_ADDR`, `VAULT_ADDR`, `SETEC_SERVER` or `AWS_ENDPOINT_URL`, so that a repository you cloned cannot have your token sent to a server of its choosing.
  `--no-fallback` turns it off for one run, and [the reference](docs/reference/declaration-file.md#fallback) says which stores can be named and why the others cannot.
  The stores were stand-ins in every test of it.
- The access log names the store a value came from and the entries that were asked for, and never an answer.

#### Certificates and keys

- `type`, `from` and `format` deliver part of a stored certificate or key to a command: the certificate, its issuers, the whole chain or the PKCS#8 key, as PEM or DER.
  `safix.convertedSecrets` installs the same on NixOS, nix-darwin and home-manager.
  A value that does not convert is refused with `safix::key_unconvertible` before the command starts or a host's secrets change ([guide](docs/guides/certificates-and-keys.md)).
- The typed generator `pkcs12_keystore` writes a password-protected PKCS#12 file from a key, its certificate and an optional chain, and `reencoded_private_key` rewrites an RSA key as PKCS#1 or PKCS#8, or an EC key as SEC1 or PKCS#8.
  Both work in `safix.toml` without Nix, given OpenSSL 3 and, on Linux, bubblewrap.
  The keystores are read back by OpenSSL and by Java 21; NiFi, JDBC drivers and .NET were not run.
  safix does not import PKCS#12 files; `safix::pkcs12_not_imported` gives the commands that extract one.

#### Hosts

- `flake.safix.machines.<name>.pending = true` declares a host before its recipient is known.
  Its configuration evaluates and builds; its installer makes the host's identity, refuses with `safix::machine_pending` and prints the recipient to declare; `safix check` fails until it is declared.
  [Bringing up a new host](docs/guides/unattended-hosts.md) gives one path from the first boot on.
- `neededFor = "bootloader"` with `acceptUnencryptedBoot = true` installs a value just before the boot loader is, for a `boot.initrd.secrets` source or a GRUB password file.
  NixOS installs the boot loader before it activates, so a value of the activation phase was missing on the first switch and one switch late after a rotation; an evaluation warning now names such an entry.
  It is checked on virtual machines with systemd-boot and GRUB.

#### Sync targets

- `gitlab` creates an absent GitLab CI/CD variable of a project or group, and pulls an existing one; it replaces none, because GitLab offers no condition on a replacement and keeps no earlier value ([guide](docs/guides/gitlab-variables.md)).
- `heroku` serves config vars in all four modes.
  A sync that writes restarts the app, once for all the vars it sets; a change of another writer's that was replaced is reported with the release that still holds it ([guide](docs/guides/heroku-config-vars.md)).
- `vercel` creates a sensitive environment variable a project does not have ([guide](docs/guides/vercel-environment-variables.md)).
- `cloudflare-worker` adds a secret to a new version of one Worker and leaves deploying it to you.
  Until that version is deployed `wrangler secret put` is refused for the Worker, and its next upload inherits the secret ([guide](docs/guides/cloudflare-worker-secrets.md)).
- None of the four services was contacted: each was a stand-in written from the service's documentation or source, and each guide says what is unobserved and what safix does where an assumption is wrong.

### Changed

- A commit in a vault says `chore(safix): update the vault` and names no entry, because the vault's history would otherwise publish what its file names hide.
- A malformed `prompt` in `safix.toml` is refused with `safix::declaration_invalid`; every `prompt` was refused with `safix::declaration_field_refused`.
- The `check/1`, `list/1`, `sync/1` and `audit/1` documents and the access-log record may carry the new findings and fields.
- The packaged command carries bubblewrap on Linux, which `SAFIX_BWRAP` overrides.
- An initrd-phase entry with `restartUnits` or `reloadUnits`, which never took effect, and an embedded initrd identity whose `keyFile` is under `/run`, get an evaluation warning.

### Fixed

- With a vault declared, `safix set`, `generate`, `rotate`, `fix`, `enroll` and `migrate` into declared entries refused with `safix::no_audience_for_file`, and `safix check` missed a changed recipient.
  The tests used names written by hand on both sides; a check now walks a vault's whole life over the names the module gives.
  An existing vault needs no migration.
- `safix get` and `safix view` print a public output, where they refused with "document key does not exist".
- The secretspec endpoint serves a public output, which it answered as missing.
- `safix sync` and `safix audit` read a mapped public output from its plaintext file; a push was refused as holding no value, and an audit could call an empty store agreeing.
- `safix fix` finishes a move into a vault document that already exists.
- `safix check` reports the revoked copy of a shared entry in a vault as a revocation.
- `safix fix` moves a document into or out of a vault when some names declared in it have no value yet.
- `safix enroll` commits the audience records of raw age files with the rest.
- `safix list` prints a generator's description on one line.
- The guides said that clan's `--fake-prompts` answers prompts, which it does not, and that safix could only overwrite a Worker's secret.
- [The vault guide](docs/guides/vault.md) described a rotation of the naming key that did not work, and now gives one that is checked.

## [0.7.0] — 2026-12-27

These changes sync entries with 26 more stores and judge one entry mapped to several stores together, install values as copies and in the activation and initrd phases, encrypt to declared age plugins, mint post-quantum identities by default, and generate a migration plan from agenix, agenix-rekey or sops-nix.
`Cargo.toml` reads `0.7.0`.
[Upgrading to 0.7](docs/guides/upgrading-to-0-7.md) gives the steps in order.

**Breaking** (nix surface, `safix.toml`): `neededForUsers` is replaced by `neededFor`, one of `"services"`, `"users"`, `"activation"` and `"initrd"`, in `safix.importedSecrets`, `flake.safix.catalogue` and `flake.safix.users.<user>.private`, and `needed_for_users` by `needed_for` in `safix.toml`.
Write `neededFor = "users"` for `neededForUsers = true`, and delete `neededForUsers = false`.
A declaration that still sets the old name, to either value, is refused with a message naming the new one.
A module that `safix migrate` generated for the `safix` target before 0.7.0 may hold the old name and needs the same edit; a migration plan's own `neededForUsers` field keeps its name.
**Breaking** (nix surface, `safix.toml`): a recipient of an age plugin (`age1<plugin>1…`) other than the YubiKey plugin is refused unless the plugin is declared, where 0.6.2 evaluated such a recipient declared in nix.
Declare it under `flake.safix.agePlugins.<plugin>` or `[age_plugins.<plugin>]`, with `interactive = false` if its key decrypts with nobody present.
**Breaking** (nix surface): a recipient that needs a person present, which is a YubiKey's, a tagged one (`age1tag1…`, `age1tagpq1…`) or that of a plugin not declared `interactive = false`, is refused at evaluation as the `recipient` of a person or a machine.
Move it to that person's `recoveryRecipients` and declare a software recipient in its place.
**Breaking** (nix surface): the home-manager option `safix.identity.generateKey` mints a hybrid post-quantum identity where the key file is absent; it minted a classic X25519 one.
Set `safix.identity.generateKeyKind = "classic"` for a profile that shares raw age files with a machine or a hardware key; an identity file that exists is not touched.
**Breaking** (nix surface): the words of the 26 new sync targets are reserved, so a mapping named `gopass`, `passage`, `kubernetes`, `doppler`, `fly` or any other target word is refused by the mapping checks and by `safix sync` and `safix audit`.
Rename the mapping; `safix sync -h` lists every target word.
**Breaking** (nix surface): a `safix.templates.<name>` whose `content` is the empty string is refused at evaluation, where it installed an empty file; remove the template.
**Breaking** (nix surface): with `flake.safix.declarationFile` set, a mapping declared in nix that breaks a rule of its target, such as two mappings at one address, fails evaluation with `safix::declaration_invalid`, where only the flake check failed; correct the mapping the message names.
**Breaking** (command): `safix keygen <user>`, `safix keygen --kind age` and `safix init` mint a hybrid post-quantum identity unless `--classic` is given; they minted a classic X25519 one.
A script that needs a classic recipient adds `--classic`, and so does a run whose `age-keygen` is older than 1.3.0, which is otherwise refused with `safix::keygen_kind_mismatch`.
Everyone who opens a file encrypted to a hybrid recipient needs sops 3.12.0 or age 1.3.0 or later.
**Breaking** (command): `safix adduser` and `safix init --recipient` check a recipient down to its bech32 checksum and refuse a mistyped one with `safix::bad_recipient`; copy the recipient again from `safix keygen --show`.
An `ssh-rsa` recipient under 2048 bits is refused with `safix::rsa_recipient_too_small` before age or sops is asked to use it; replace the key.
**Breaking** (command): a write whose audience holds a tagged recipient is refused with `safix::tag_recipient_needs_age` for a raw age file unless age is 1.4.0 or later, and with `safix::tag_recipient_needs_sops` for a SOPS file unless sops is later than 3.13.3.
Remove the tagged recipient from audiences of SOPS files until such a sops is in use.
**Breaking** (command): a raw age write to an audience mixing hybrid and classic recipients carries the code `safix::raw_age_recipients_mixed` where it carried `safix::document_operation`, and `safix fix` refuses it before it writes anything.
Give the hybrid person a classic identity, or keep the value in a SOPS format.
**Breaking** (command): one rule decides which SSH private keys are offered, for SOPS and raw age files alike: the keys `SAFIX_AGE_SSH_KEY_PATHS` names, or none where it is set and empty; where it is unset, the key `SOPS_AGE_SSH_PRIVATE_KEY_FILE` names; otherwise `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`.
In 0.6.2 sops also tried the two default keys whatever `SAFIX_AGE_SSH_KEY_PATHS` said, and an empty value counted as unset.
Add `~/.ssh/id_ed25519` to `SAFIX_AGE_SSH_KEY_PATHS` if you set that variable and open files with the default key.
**Breaking** (command): sops no longer finds an identity by itself, because safix starts it with `HOME` and `XDG_CONFIG_HOME` set to `/var/empty` and without `SOPS_AGE_SSH_PRIVATE_KEY_CMD`.
Name an SSH key that a command printed by its path in `SAFIX_AGE_SSH_KEY_PATHS`.
`safix run` removes `SOPS_AGE_SSH_PRIVATE_KEY_CMD` from its command too, unless `--inherit-identity` is given.
**Breaking** (command): one age identity file is offered: the one `SOPS_AGE_KEY_FILE` names, else the one `SAFIX_AGE_KEY_FILE` names, else the default.
In 0.6.2 sops also read its own default file beside the one it was given.
Put the identities of both in one file; the identities of `SOPS_AGE_KEY` are still offered beside it.
**Breaking** (command): `safix get` and `safix view` exit 1 when no identity opens the file, where they exited with the 128 of sops, and refuse with `safix::document_operation` and a list of every place an identity was looked for.
A script that branches on 128 branches on a non-zero status, or on that code.
**Breaking** (command): a read goes on to the next identity only when the one before did not open the file, and any other failure, such as a damaged file, ends it.
In 0.6.2 a SOPS file was tried again with each SSH key named, whatever the failure was.
Correct what the refusal names; another identity would have met the same failure.
**Breaking** (command): an age identity file encrypted with a passphrase is unlocked by safix at the terminal, once per run, and no longer through sops and gpg-agent, so a run without a terminal is refused with `safix::identity_passphrase_needs_terminal`.
Point `SAFIX_AGE_KEY_FILE` at an unencrypted identity file for such a run.
`safix keygen`, `safix init` and `safix enroll` refuse to append to an encrypted file with `safix::identity_file_encrypted`.
**Breaking** (command): `safix check` reports `safix::check::generated_orphan` and exits 1 for each public output or generator record that no declaration names, such as one left by a removed or renamed entry.
Run `safix prune`, which lists those files, asks once and removes them in one commit.
**Breaking** (command): a yes/no question, a `line` prompt and a `multiline` prompt at a terminal discard what was typed before they appeared, so a script that types an answer ahead answers nothing.
Pass `--yes` where the subcommand takes it, or have the script wait for the question.
**Breaking** (command): a person who is granted a generated entry no longer runs its owner's generator: `safix generate <grantee>` leaves it out, and `safix generate <grantee> <entry>` is refused with `safix::no_generator`.
Run `safix generate <owner> <entry>`.
**Breaking** (command): one `safix sync` judges every selected mapping of one entry together across the store targets, clan excepted.
Where two stores changed to different values since the last run, nothing is written for that entry and every mapping of it reports `conflict`; in 0.6.2 the target that ran first won.
A mapping that cannot be read withholds the others of its entry with `safix::sync_group_incomplete`.
Settle such an entry by changing one of the stores, or run `safix sync <target> <mapping>`, which judges that mapping alone.
**Breaking** (command): a two-way mapping records its last agreement in a new format, which 0.6.2 and earlier do not read.
An older safix syncing the same mapping reports `conflict` once the two sides differ, so upgrade every machine that runs `safix sync` against one store together.
**Breaking** (command): with `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` both set, `safix sync 1password` refuses every mapping whose mode writes 1Password with `safix::manager_mode_refused` before it runs `op`.
Unset them to write through a signed-in `op`, or use `1password-to-safix`.
**Breaking** (command): `safix migrate plan` is a subcommand of its own, so a plan file named `plan` is given as `safix migrate ./plan`.
**Breaking** (command): the 0.7.0 command does not read the declarations of a 0.6.2 flake module, nor the 0.6.2 command those of a 0.7.0 one; the mismatch is refused with `safix::nix_schema_mismatch`.
Update the flake input and the command together.
**Breaking** (`safix-core`): `model::PromptKind`, `model::TypedKind`, `ciphertext::Format`, `deliver::format::Format`, `import::Format`, `access::Verb`, `sandbox::Backend`, `enroll::custody::Transport`, `provider::request::Call` and `nix::Attribute` are `#[non_exhaustive]`, so a match on one outside the crate needs a wildcard arm.
The enums `deliver::Masking`, `generate::Select`, `install::Phase`, `install::Delivery` and `offer::IdentityKind`, which are new, are non-exhaustive from the start.
`Code`, which is exhaustive, gains 66 variants, `check::codes::FindingCode` gains `GeneratedOrphan`, `bridge::Target` gains `Store`, and `nix::Attribute` gains `AgePlugins` and `Stores`.
**Breaking** (`safix-core`): `sync::run` takes the target and returns `sync::Runs`, one report per store target, and `pass::run`, `bitwarden::run` and `onepassword::run` are removed.
`pass::Outcome` and `onepassword::Outcome` give way to `sync::Outcome`, which gains `Contested`, and `endpoint::Endpoint`, `endpoint::judge` and `audit::Report` change with the shared engine.
`sync::FORMAT`, `pass::FORMAT`, `bitwarden::memory_of`, `bitwarden::Bitwarden::recorded` and the `commit_subject` functions of the sync modules are no longer public.
**Breaking** (`safix-core`): `generate::run` takes a `generate::Select`, `keygen::run` takes the identity kind, `migrate::run` takes a function that finds the workspace, and `adduser::Confirm::scaffold` takes the question to write.
`ciphertext::Identities::from_environment` returns a `Result`, `Identities` gains `order`, `Sops::decrypt_document_json` takes the identities, and `Sops::update_keys_command` and `Sops::rotate_command` are no longer public.
`needed_for_users` becomes `needed_for` in `model::Placement` and in the `install` manifest entry, `init::Request` has `classic` in place of `hybrid`, and public fields are added to `Placement`, `Prompt`, `Generator`, `GovernedFiles`, `Contract`, `ContractEntry`, `deliver::Delivery`, `enroll::Options` and the `install` manifest's types, so code that builds one names them.
`inputs::Tree::add_dependency` takes the directories to place a dependency under in place of its producer's name.
**Breaking** (`safix-core`): `Error::SourceHasNoValue` and `Error::SyncSourceEmpty` name the person whose generator mints the entry in `minted_by`, in place of the boolean `generated`, and `Error::NoGenerator` and `rotate::Due` gain `minted_by`.
Code that builds one, or matches its fields without `..`, names the new field.

### Security

- If a two-way mapping's companion entry can be read by someone who cannot read the mapped value, treat a weak value there as guessable and replace it.
  Up to 0.6.2 a two-way mapping on KeePassXC, `pass`, Bitwarden or 1Password recorded its last agreement as an unsalted SHA-256 digest of the value, against which guesses cost almost nothing.
  Now the record is an Argon2id hash under a random salt of its own, over 19 MiB of memory for each guess.
  An old record is replaced when its mapping next writes an agreement; deleting it removes it sooner, and the mapping then reports `conflict` until a one-way mode settles it, if its two sides differ.
  A record that is damaged, or in a format a newer release wrote, is refused with `safix::sync_memory_unreadable` where the two sides differ.
  The clan target keeps its own record, which is encrypted to the audience of the entry it is about.
- To protect values against a recording made now and decrypted later with a quantum computer, move your own identity to a hybrid one with [the steps in the identity guide](docs/guides/identity-backup.md#moving-to-a-hybrid-identity).
  New identities are hybrid by default, X25519 combined with ML-KEM-768; identities you hold are not changed.
  An SSH recipient, a YubiKey's recipient and a machine's recipient derived from its SSH host key stay classic, and a file shared with one is only as protected as that recipient.
- Echo is off from the start of every run that may ask for a hidden value: `generate`, `rotate` and `enroll`, and `sync` and `audit` over every target or over KeePassXC or Bitwarden, as it already was for `set` and `set --missing`.
  In 0.6.2 a value typed while one of those verbs evaluated was shown by the terminal and then discarded.
  Yes/no questions discard what was typed before they appeared, so an early `y` no longer confirms a question nobody had seen.
  A tool safix starts that asks for itself, such as `pinentry` or an age plugin, can still read a key typed before its prompt; [What a run does to the terminal](docs/reference/cli.md#what-a-run-does-to-the-terminal) states the limits.
- A recipient of an age plugin is refused until the plugin is declared, because encrypting to it runs `age-plugin-<name>` from `PATH`.
- A tagged recipient is written only by an age or sops that writes the `p256tagv2` stanza, because the earlier stanza lets someone holding the files find which were encrypted to one recipient.

### Added

#### Sync targets

- `safix sync` and `safix audit` serve 26 more stores, each through the store's own command and with values on standard input or a pipe, never in an argument vector.
  safix logs in to none of them and deletes nothing in them.
  Each is declared under `flake.safix.<target>` or a table of `safix.toml`.
  A write to a secret server, a cloud secret store, Doppler or Infisical is read back, and `safix::secret_store_write_unverified` refuses one that did not store the value sent.
  [The targets at a glance](docs/reference/cli/password-managers.md#the-targets-at-a-glance) compares them; what each serves and what was observed of it is this:
  - `secret-service`, the desktop keyring, in all four modes: the real `secret-tool` with GNOME Keyring, and not KeePassXC's or oo7's keyring ([guide](docs/guides/secret-service.md)).
  - `sops-file`, a value in a SOPS file safix does not govern, in all four modes: the real sops 3.13.3 with age recipients, and not with PGP or cloud keys ([guide](docs/guides/sops-files.md)).
  - `age-dotenv`, a line of a dotenv file encrypted whole with age, in all four modes: the real age ([guide](docs/guides/age-dotenv.md)).
  - `gopass`, in all four modes: the real tool over GnuPG, on Linux ([guide](docs/guides/gopass-and-passage.md)).
  - `passage`, in all four modes: the real tool, on Linux ([guide](docs/guides/gopass-and-passage.md)).
  - `ejson`, read only: the real tool ([guide](docs/guides/ejson.md)).
  - `kubernetes`, a key of a Secret, in all four modes: the real `kubectl` against a stand-in server, and no cluster ([guide](docs/guides/kubernetes.md)).
  - `macos-keychain`, in all four modes: a stand-in for `security`, and nothing on a Mac ([guide](docs/guides/macos-keychain.md)).
  - `setec`, in all four modes: a stand-in for the client, and no server ([guide](docs/guides/setec.md)).
  - `lastpass`, in all four modes: the real client built with its own mock server, and not LastPass ([guide](docs/guides/lastpass.md)).
  - `protonpass`, which pulls an item or creates an absent one and never changes one that exists: a stand-in; the real client's help and signed-out answers were read by hand ([guide](docs/guides/proton-pass.md)).
  - `dashlane`, read only: a stand-in for the client ([guide](docs/guides/dashlane.md)).
  - `bws`, Bitwarden Secrets Manager, read only: a stand-in; the real client was run once by hand against a local server ([guide](docs/guides/bitwarden-secrets-manager.md)).
  - `passbolt`, read only: the real client against a stand-in server ([guide](docs/guides/passbolt.md)).
  - `keeper`, read only: a stand-in; the real command's signed-out answer and its output for cached records were seen once by hand ([guide](docs/guides/keeper.md)).
  - `openbao`, over KV version 2, in all four modes: the real client and an OpenBao development server ([guide](docs/guides/secret-servers.md)).
  - `hashicorp-vault`, over KV version 2, in all four modes: a stand-in written from Vault's documentation, and neither the client nor a server ([guide](docs/guides/secret-servers.md)).
  - `aws-secrets-manager`, in all four modes: the real AWS CLI against a local emulator, and not AWS ([guide](docs/guides/secret-servers.md#what-was-observed-1)).
  - `aws-parameter-store`, in all four modes: the real AWS CLI against a local emulator, and not AWS ([guide](docs/guides/secret-servers.md#what-was-observed-1)).
  - `google-secret-manager`, in all four modes: a stand-in for `gcloud`, and not the service ([guide](docs/guides/cloud-secret-stores.md)).
  - `azure-key-vault`, in all four modes: a stand-in for `az`, and not the service ([guide](docs/guides/cloud-secret-stores.md)).
  - `scaleway-secret-manager`, in all four modes: a stand-in for `scw`, and not the service ([guide](docs/guides/cloud-secret-stores.md)).
  - `doppler`, in all four modes: a stand-in; the real client was run by hand against a local one for the API, and not the service ([guide](docs/guides/doppler-and-infisical.md)).
  - `infisical`, in all four modes: a stand-in; the real client was run by hand against a local one for the API, and not the service ([guide](docs/guides/doppler-and-infisical.md)).
  - `fly`, Fly.io app secrets, in `backup` alone, which creates an absent secret and replaces none, because the service returns no stored value: the real `curl` over loopback, and not the service ([guide](docs/guides/fly-secrets.md)).
  - `cloudflare`, Cloudflare Secrets Store, in `backup` alone for the same reason: the real `curl` over loopback, and not the service ([guide](docs/guides/cloudflare-secrets-store.md)).
- One entry can be mapped to several stores, with safix as the hub: a change in one store reaches safix and the others in the same `safix sync`.
  `safix audit` prints an `across stores` table of each such entry, and `linked` under `--json`.
- `flake.safix.mirrors.<name>` and `[mirrors.<name>]` declare mappings for many entries at once, selected by user, group, name pattern and delivery scope; a group is selectable in nix only, because groups are declared there.
- `safix.toml` declares store targets, their mappings and mirrors; the clan bridge stays in nix, because it reads a clan flake.
- [Coming from secretspec providers](docs/guides/coming-from-secretspec-providers.md) says what safix offers for each store secretspec reaches.

#### Identities and recipients

- `safix enroll <user> --plugin <name>` enrolls the key of a declared age plugin as a recovery recipient and proves it by opening one of the person's files.
  It is tested with age-plugin-tpm's software TPM and with a stand-in plugin; no hardware TPM, FIDO2 key or Secure Enclave was observed.
- `packages.safix.withAgePlugins [ … ]` is the packaged command with more age plugins on its `PATH`.
- Tagged recipients are accepted in audiences and as recovery recipients, under the version conditions above.
- `SAFIX_IDENTITY_ORDER` names which kinds of identity are offered, `file`, `plugin`, `ssh` and `pgp`, and in which order; each kind is offered alone, so a hardware key is not asked for a file another identity opens.
  The home-manager options `safix.identity.order` and `safix.identity.exportToSession` export the order and the profile's identities to the login session.
- An age identity file encrypted with `age -p` opens SOPS and raw age files at a terminal, with its passphrase asked once per run and never written to a disk.
- `safix.identity.deriveHostKeyTypes = [ "ed25519" "rsa" ]` lets a NixOS or nix-darwin host decrypt with its RSA host key, and `safix upload` writes one; the default stays ed25519 alone.
- `safix.identity.sshKeyCommand` reads the SSH private key a host decrypts with from a command's output, held in memory.
- `safix.identity.generateKey` is available at system scope as well, mints whether or not any secret is installed, and writes the recipient to `<keyFile>.pub`, so a host can mint its own identity and be [enrolled afterwards](docs/guides/unattended-hosts.md#enrolling-a-host-that-minted-its-own-identity).

#### Installing values

- `delivery = "copy"` on an entry or a template installs a regular file in place of a link, for a program that refuses links.
  An explicit path must be on a filesystem as volatile as the store, and any other is refused with `safix::install_copy_destination_unsafe` before anything is decrypted.
- `neededFor = "activation"` installs a value for another activation step to read, and `neededFor = "initrd"` installs it in the systemd initrd and removes it before the switch to the root filesystem.
  The initrd decrypts with an identity of its own, `safix.initrd.identity.keyFile`, and embedding that identity in the initrd needs `safix.initrd.acceptUnencryptedIdentity`.
  The phases are checked on a booted NixOS virtual machine, and not on physical hardware.
- `safix.templates.<name>.file` reads a template's text from a file, and `name` sets the rendered file's name.
- `finixModules.safix` installs values on [Finix](https://github.com/finix-community/finix), through activation steps alone; it is checked on a booted virtual machine.

#### Handing values to a process

- `safix run --redact` replaces the delivered values in the command's standard output and standard error with `[REDACTED]`, and `redact = true` on a scope or an entry does so by declaration.
  It is a filter over two streams and not containment; [the guide](docs/guides/process-delivery.md#mask-values-in-what-the-command-prints) lists what passes through it.
- `safix run --set-missing` asks at the terminal for each selected required value that is missing, stores it, and then starts the command.
- `safix credential aws`, `safix credential cargo` and `safix credential terraform` answer each tool's credential helper protocol from declared entries.
  The protocols are tested by playing each tool's side; the tools themselves were not run.
- `flake.safix.delivery` declares in nix what `[profiles.default]` and `[scopes]` declare in `safix.toml`: scopes, variables, descriptions, required entries, composed values and `redact`.

#### Generators

- The typed generator `dhparams` writes Diffie-Hellman parameters, an RFC 7919 group by default; generating a fresh prime was not observed to finish against the real `openssl`.
- `tags` on a generator and `safix generate --tag <tag>` run a group of generators together.
- `intermediary = true` marks an entry that only generators and composed values read; it is installed nowhere and refused by `safix run --only`.
- A generator reads an entry another person granted, by its name, and another person's public output as `<owner>/<name>`.
- The prompt type `multiline-hidden` reads several lines without echo, and `persist = true` stores a prompt's answer with no script.
- `safix prune` removes the public outputs and generator records no declaration names, and never an encrypted file.

#### Migration

- `safix migrate plan --from agenix|agenix-rekey|sops-nix --out <directory>` writes a migration plan and the safix declarations from the other tool's configuration, and decrypts nothing.
- A plan with `deploymentTarget` set to `declared` moves each value into an entry the repository declares, verifies every one and commits them in one commit, or puts everything back.
- A passphrase-protected `ageKeyFile` in a plan is unlocked once for the run; a YubiKey or FIDO2 identity was not observed in a migration.

### Changed

- `safix fix` runs `sops updatekeys` and `sops rotate` with one kind of identity at a time, so without `--yes` a file whose first kind does not open it asks for its confirmation again.
- Raw age files are also opened with `SOPS_AGE_KEY`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE` and the default SSH keys, which only SOPS files were.
- The claim `safix provider register` writes also passes `SOPS_AGE_SSH_PRIVATE_KEY_FILE` and `SAFIX_IDENTITY_ORDER`; run it again if you registered by hand and set either.
- `safix.identity.generateKey` prints the recipient when it mints one and writes `<keyFile>.pub` at every activation.
- The `audit/1` and `sync/1` documents may carry the new targets' words, `linked` and `contested_with`, `check/1` may carry `safix::check::generated_orphan`, and an access-log record may carry the verb `credential`.
- The plan and receipt schemas require `deploymentOutput` for every target but `declared`.
- The packaged command pins `openssl`, which `SAFIX_OPENSSL` overrides, and `safix-core` depends on `argon2`.
- The flake gains the input `finix`, which only a check reads.

### Fixed

- `safix generate <grantee>` could mint and commit a value whose generator belongs to the person who granted it.
- A change in one store reached the entry's other stores only on a second `safix sync` when their targets had already run.
- A file encrypted to `~/.ssh/id_ed25519` opened as a SOPS file and not as a raw age file.
- A hardware key could be asked to touch for a SOPS file that an identity in the identity file opens.
- A migration asked for the passphrase of a protected age identity once per raw age source; it asks once per run.
- `safix check` and `safix rotate --due` reported a granted entry its owner's generator mints under the person it was granted to, with a command that could not mint it.
  They report it once, under the owner, and `safix rotate --due <grantee>` names the owner's command.
- The secretspec endpoint answered `operation_failed` for a raw age file none of your identities opens, and for such a SOPS file where several SSH keys were named.
  It answers `permission_denied` for both, as it did for other SOPS files.
- On macOS an identity file only at `~/Library/Application Support/sops/age/keys.txt` opened SOPS files and not raw age files, and `safix keygen` started a second file under `~/.config`.
  safix finds that file, and appends to it where there is none under `~/.config`; a test covers the rule, and nothing was run on a Mac.
- The secretspec endpoint could start writing a value just after its request's deadline, when the machine held it between reading its two clocks.

## [0.6.2] — 2026-12-25

These changes close two exposures of the operator's terminal: a generator script could read what was typed at it while the script ran, and a card tool started by `safix enroll` inherited the controlling end of the terminal safix answers it on.
`Cargo.toml` reads `0.6.2`.

### Security

- If you ran generators whose declarations or `runtimeInputs` you did not trust, treat what you typed while their scripts ran as read, and change any passphrase or PIN among it.
  Up to 0.6.1 on Linux, a generator script or validation fragment could open the operator's terminal, read what was typed while it ran, including keys typed ahead of a later prompt, and write to the terminal outside its output.
  A test reproduced this against 0.6.1.
  On a kernel older than 6.2, or with `dev.tty.legacy_tiocsti` set to 1, it could also have pushed input into the terminal; this was not observed.
  Before 0.3.0 scripts ran with no sandbox.
  Now on Linux a script and its validation fragments run in a session of their own with no controlling terminal, and their output is relayed through pipes.
  On macOS the pipe change applies and the sandbox profile denies the terminal device; nothing was run on a Mac.
  [The threat model](docs/concepts/threat-model.md#generator-scripts-and-the-terminal) states what a script is given and what earlier releases exposed.
- `safix enroll` no longer passes the controlling end of the pseudo-terminal it answers card tools on to the tool.
  In 0.3.0 through 0.6.1 the tool inherited it, so a program the tool left running could have kept that terminal open and read later input on it.
  None was observed to be left running.

### Changed

- What a generator script or a validation fragment prints now arrives through safix, which copies it to its own standard output and standard error, rather than from the script directly.

## [0.6.1] — 2026-12-24

These changes close two exposures present since 0.2.0: a value written into a SOPS file after someone left its audience stayed readable by them, and a value typed before its prompt appeared was echoed and stored.
They also print requested help on standard output, describe `safix.toml` with a JSON Schema, and test the secretspec endpoint against secretspec 0.22.0.
`Cargo.toml` reads `0.6.1`.

**Breaking** (command): help asked for with `-h`, `--help` or `safix help` is printed on standard output, where it was printed on standard error; it still exits 0.
A script that read help from standard error reads nothing there now.
A bare `safix` still prints the list of verbs on standard error and exits 1.
**Breaking** (command): the comment header of the generated `.sops.yaml` changes once, so after upgrading `safix check` reports `safix::check::policy_differs` and exits 1, and a consumer's `safix-policy-drift` check fails, until `safix fix` rewrites it.
That run changes comment lines of `.sops.yaml` alone, and no recipient or ciphertext.
**Breaking** (command): a write of a new value into an existing SOPS file gives the file a new data key, so every value in it gets new ciphertext and the diff of the write covers the whole file; see Security.

### Security

- From 0.2.0 through 0.6.0, removing someone from a SOPS file's audience kept that file's data key: `safix fix` re-wrapped the key it found, and every later write into the file kept it, including the replacement values the revocation guidance asked for.
  Someone removed who could still read the repository could unwrap that data key from an earlier commit with their own identity and decrypt any value written into that file after their removal.
  A raw age file, a file created after the removal and a file safix encrypts whole were not affected.
  Now `safix fix` re-encrypts a SOPS file under a new data key, with `sops rotate` in the same diff, when its re-wrap takes a recipient out of it, and says so for each such file; a re-wrap that only adds recipients keeps the data key.
  Every write of a new value into an existing SOPS file, by `set`, `edit`, `import`, `sync`, `generate` or `rotate`, draws a new data key for that file, once per file in a generator run; writing the value a file already holds changes nothing.
  What to do: set or rotate again every value written into a removed person's former files since the removal; [the threat model](docs/concepts/threat-model.md#the-exposure-in-060-and-earlier) shows how to find those writes, and how to give a file a new data key before editing it with `sops` directly.
  The `.sops.yaml` header names `safix set` and `safix rotate` as the way to revoke, and a direct `sops` edit only after `sops rotate --in-place <file>`.
- From 0.2.0 through 0.6.0, a value typed before `safix set` showed its prompt was echoed by the terminal and accepted as the value; the same held for a generator's hidden prompt from 0.2.0, the card PIN and the database password from 0.3.0, and `set --missing` from 0.5.0.
  An interrupt at a hidden prompt left the terminal with echo off.
  Now `set` and `set --missing` turn echo off before they evaluate the declarations when standard input is a terminal, every hidden prompt discards what was typed before it appeared, and echo is put back after Ctrl-C, `SIGTERM`, `SIGHUP`, `SIGQUIT` or a closed output stream.
  Keys typed before the process starts are still echoed by the shell's terminal, which safix cannot reach.
  `generate`, `rotate`, the card PIN and the database password turn echo off only at their prompt, so keys typed while they evaluate are echoed and then discarded.
- safix sets `SOPS_AZKV_ALLOWLIST=none` for every sops process it starts unless the operator set it to a non-empty value, as it already did for `SOPS_HC_VAULT_ALLOWLIST`, so a sops that reads it refuses a Key Vault URL named in a file's metadata before presenting the operator's Azure credentials.
  sops 3.13.3, the release safix is tested against, does not read the variable, so with it this protects nothing; it takes effect only with a later sops release that reads it.

### Added

- `safix schema declaration-file` prints a JSON Schema for `safix.toml`, read as the JSON an editor such as Even Better TOML makes of it; [Declaration file](docs/reference/declaration-file.md#editor-schema) shows how to name it in the file and what it cannot express.
  The `safix-json-schemas` check holds it to the parser: every case the integration suite's parser accepted validates, every case it refused for its shape does not, and every `safix.toml` the repository ships and every TOML block in the reference validates.
- The secretspec endpoint is checked against secretspec 0.22.0 as well as 0.21.1: `safix-secretspec-conformance-0-22-0` runs secretspec's own IPC conformance runner built from the 0.22.0 source, `safix-secretspec-walk` walks the documented route with each release, and `safix-secretspec-provider-vm` runs 0.22.0.
- On NixOS with userborn and an early (`neededForUsers`) entry, a switch that changes an early value restarts `userborn.service`, so the new password file is read at the switch rather than at the next boot.
  A structural check of the unit's restart triggers holds this; it has not been observed on a running machine.
- safix is tested against age 1.4.0 as well as 1.3.2: the check `safix-integration-age-1-4-0` runs the built integration suite with age 1.4.0 on `PATH`.
  age 1.4's `age-keygen` mints a hybrid post-quantum key unless given `-pq=false`; safix names the kind it wants on both versions.
- The environment reference states which SSH private keys open a SOPS file and which open a raw age file, and documents `AGE_PQC_REQUIRED` and `SOPS_AZKV_ALLOWLIST`.

### Changed

- `safix view` and `safix edit` without an entry name take the terminal before they evaluate the declarations, so keys typed meanwhile are not echoed and become the picker's query once it opens; `^C` still interrupts the evaluation.
  `safix view` with a lone argument holds the keys the same way until the evaluation shows the argument named an entry, and then leaves them for the shell.
- The secretspec guide states that secretspec 0.22 keeps 0.21.1's limits and sends a read again, up to three attempts, when the endpoint answers `unavailable`.
- The CI guide says that `age-keygen` from age 1.4 needs `-pq=false` to mint the classic key the guide shows.
- The test of the picker's editing keys waits for each change to be drawn before it types the next keys, so it no longer fails on a loaded machine; the picker read every key in order before and after.
- Every test fixture that mints an age identity names the kind it wants.
- The walk harness for the samples types a value only after its prompt appears.

### Fixed

- `safix run` marks its child as being started before it starts it, so a signal that arrives just after the child begins is forwarded to the child.
  Before, a `SIGINT` or `SIGTERM` in that gap was taken as safix's own: the run removed its staged files and exited 130 or 143, and the child was left running without the signal.
  The cause was read from the code after a test caught the exit status on two machines; it was not reproduced on demand.
- `safix audit clan` no longer reports as lingering a var clan lists as declared but not set, and no longer reads a line of a multi-line public value as a var of its own.
- `safix adduser` names an `age1<type>1…` recipient of an age plugin or hardware key safix does not enrol, such as `age1fido2-hmac1`, `age1tpm1` or `age1se1`, by its type in the `safix::bad_recipient` refusal, with the recipient kinds safix does enrol, where it called it malformed.
- When `age` fails while `AGE_PQC_REQUIRED` is set to a value that refuses the call, the `safix::document_operation` refusal names the variable, its value and the value that allows the call.
- `safix::clan_address_unresolved` names `clan vars list`, which lists every var of the clan with shared ones under Shared, and `clan vars list <machine>` for clan releases up to 26.05.
- `safix keygen`'s macOS line `export SOPS_AGE_KEY_FILE=…` is said to serve standalone sops and clan's sops backend, where it said clan; clan's age backend reads `AGE_KEYFILE`, as the environment reference now says.
- Statements about upstream tools are corrected against their sources:
  - clan: `vars export` writes every machine's vars, secret ones included, to plaintext, not one machine's folder; a lingering var leaves clan's listing once clan's configuration stops declaring it, where the audit report and `audit -h` said clan's own command removes it.
  - sops-nix: its nix-darwin module declares neither `restartUnits` nor `reloadUnits`, so the nix-darwin guide no longer says it accepted them; a sops-nix destination encrypted to an SSH public key opens only with `sops.age.sshKeyFile` or `sops.age.sshKeyCmd`, from sops-nix `59705de` on, which the migration guide and the migration-plan reference now say.
  - agenix-rekey: its per-host files sit where `age.rekey.localStorageDir` names in local mode and in `age.rekey.cacheDir` and the store in derivation mode, not under `rekeyed/`; the migration guide says a passphrase-encrypted master identity works as a source identity when the run has a terminal, and that a FIDO2 identity file is untested.
  - secretspec: the declaration-file reference says secretspec ignores safix's own fields and tables rather than refusing them, that 0.22 warns about each such field, and that 0.22 refuses `format` with any type but `pkcs8_private_key` or `x509_certificate`; the secretspec guide says that from 0.22 `secretspec delete` and `secretspec import --delete-source` through `sops://` remove a key from a safix file with no commit and no new stamp.
- The templates and services guide says that legacy activation reads every password file again on each switch, and that under userborn a changed early value restarts `userborn.service`.
- The 0.6.0 entry said no response holding a value is delivered after a request's deadline.
  What the endpoint guarantees is narrower: it starts no write of a value at or after the deadline and never waits for its reader past it.
  A whole response written before the deadline stays in the pipe, and the endpoint does not control when secretspec reads it.

## [0.6.0] — 2026-12-15

These changes bound every write the secretspec endpoint makes by its request's deadline, end a run cleanly when its output is closed, refuse a vault reached through a link, and give each way of using safix a sample of its own.
`Cargo.toml` reads `0.6.0`.

**Breaking** (`safix-core`): `provider::serve` takes an output implementing `AsFd` in place of `Write`, because the endpoint waits on it with `poll`.
`Error::UnknownSyncMapping` gains the field `option`, the option the target's mappings are declared under, and `Error::CompositionUnresolved`'s field `reference` becomes `problem`, which states the cause.
`Code`, which is exhaustive, gains `OnePasswordItemEmpty` and `BitwardenItemEmpty`, and `Error` gains the matching variants.
**Breaking** (command): a `SAFIX_VAULT_ROOT` that reaches the vault through a symbolic link, as `/tmp/...` and `/var/...` do on macOS, is refused by every verb with `safix::storage_path_unwalkable`, which names the link and the path it resolves to and says to set `SAFIX_VAULT_ROOT` to that path; a `SAFIX_VAULT_ROOT` with no link in it is used in its canonical form.
**Breaking** (command): bare `safix provider` refuses with `safix::provider_on_terminal` when its standard output is a terminal, as it already did for its standard input.
**Breaking** (command): a run whose write to standard output or standard error fails stops at that write, sweeps its scratch files and exits 141 when the reader closed the pipe, or 1 for any other failure.
Before, `safix list | head -1` ended in a panic with status 101 once `head` had exited, and a `--json` document or a progress line that could not be written was ignored, so the run went on changing the repository.

### Added

- Samples under `examples/` for NixOS (`nixos`), NixOS with the dendritic pattern (`nixos-dendritic`), home-manager (`home-manager`), nix-darwin (`nix-darwin`) and a machine without Nix (`without-nix`).
  `safix-examples-audiences` evaluates each NixOS host and home profile down to its build derivation, `safix-example-without-nix` runs the documented command sequence against the built command, and `safix-example-walk-nixos`, `safix-example-walk-nixos-dendritic`, `safix-example-walk-home-manager` and `safix-example-walk-nix-darwin` run each flake sample's documented commands on a fresh copy.
- The README is rewritten around those samples, giving the shortest path for each way of using safix and linking its sample and its guide.
  `examples/quickstart` is renamed `examples/services`, the sample the templates and services guide quotes.
- The Mac runbook gains a stage that observes `safix.installer.timeout` stopping an installation during activation and in the launchd job.
- The release workflow builds every archive twice, in two jobs on GitHub-hosted runners of different images, neither reading the project's binary cache nor writing any cache, and each failing unless it compiled the dependency build, the command and the archive itself.
  It compares the two SHA-256 digests of each target and fails on any difference, so a dry run goes red and a tag publishes nothing; a release attaches `REPRODUCIBILITY`, the record of each comparison, which `SHA256SUMS` lists and the attestation covers.

### Changed

- The reference pages are corrected against the code: the `check` reference lists every finding code, the environment reference documents `SOPS_AGE_KEY` and the `SAFIX_X509_*` variables a typed `x509_identity` generator sets, and refusal rows that did not match their refusals are rewritten.
- Every leg of the check workflow builds the integration suite first; where it fails, the leg leaves it and every check built from it out, builds the rest, and fails the job once.
- The interrupt tests hold the window they signal in open until the signal has landed, so a slow machine cannot let the run past it.
- A unit test holds an access-log batch that crosses a rotation to one flush per log generation it touches.

### Fixed

- The 0.5.3 entry said the secretspec provider never sends a value at or after a request's deadline; then it only never started sending one, and a write begun before the deadline could finish after it.
  It now waits for a reader in `poll` and never past the deadline: a frame holding a value that the reader has taken none of by then is answered `deadline_exceeded`, and one it has taken part of is stopped, wiped, and ends the session.
  The bytes written before the deadline stay in the pipe without their line ending, and secretspec refuses a truncated frame, so no response holding a value is delivered after the deadline.
- A response holding no value, such as a refusal, waits at most five seconds for its reader, and one not taken whole by then ends the session.
- The endpoint leaves its output's non-blocking flag as it found it: it turns the flag on only when it was off, and off again when it stops serving, by return, error or a signal the command catches.
- A pulling 1Password or Bitwarden mapping whose item exists but holds no value is refused with `safix::onepassword_item_empty` or `safix::bitwarden_item_empty`, naming the item and the mode that makes the vault the value's source.
- A composed value that cannot be built names its cause: a template that does not parse, references that form a cycle, a reference no entry of the profile is delivered as, or a reference that holds no value.
- `safix::unknown_sync_mapping` names the option the target's own mappings are declared under, where it named the keepassxc option for every target.
- `sync -h`, `audit -h`, and the refusals of a reserved target name and of a mapping name given without a target, name all five targets: clan, keepassxc, pass, bitwarden and 1password; the refusal of `--direction` off the clan target no longer speaks of keepassxc alone.
- The help names `safix rotation` beside `safix enroll` and `safix group` among the verbs delegation governs, and `edit`'s usage shows the entry name as optional.
- After a commit to the vault, safix tells the operator to run `nix flake update <input>`, the form Nix 2.19 and later accept, in place of `nix flake lock --update-input`.
- An empty `SAFIX_VAULT_ROOT` counts as unset.

## [0.5.3] — 2026-12-14

These changes put a bound on every installation and keep the secretspec provider's reads inside secretspec's deadlines.
`Cargo.toml` reads `0.5.3`.

**Breaking** (nix surface): every installation is now stopped after `safix.installer.timeout` seconds, 300 by default, where it used to run without a bound.
A host whose installation legitimately takes longer, such as one waiting on a slow age plugin or key agent, fails it after upgrading; set `safix.installer.timeout` to a larger number of seconds, or to `null` for no bound.

### Added

- `safix.installer.timeout` bounds every path that runs `safix install`: the NixOS units and activation scripts, the home-manager unit and activation, and the nix-darwin activation and launchd job.
  At the bound the installation is sent SIGTERM, and SIGKILL ten seconds later; it then exits non-zero with a line naming the option.
  At boot, where the NixOS installer runs before `sysinit.target`, a prompt nobody can answer, such as a key agent asking for a passphrase, used to hold boot forever, and under a switch it held the switch.
  The store keeps its previous generation, or the new one whole if it was published before the stop, because a generation becomes visible only by the rename of the store's symlink.
  A stop after that rename and before the restart and reload step leaves the units in the changed values' `restartUnits` and `reloadUnits` not restarted or reloaded until those values next change.
  The bound firing is observed in a NixOS VM only; under home-manager and on nix-darwin only the install scripts are checked.

### Changed

- The secretspec provider writes the access-log records of one document's entries together and flushes the log once for each log generation they reach, where it flushed once per secret; every record is still on disk before any value leaves the provider.
  A batch of thirty entries in three documents, which flushed thirty times, flushes three times when the log does not rotate during it.
- The secretspec guide states secretspec 0.21.1's limits for the provider, 10 seconds to start and answer its initialization and 30 seconds for each request after it, what fills them, the fallback warning secretspec prints when one passes, and what to do about it.
- The installer VM check bounds every guest command, VM start and power-off, and a failed step names its node, the step and the state of QEMU.
  No test user lingers during a switch, because a user manager present then adds the switch's user activation, which is not under test and on a loaded host outlasted its D-Bus calls and failed a switch; the pinned NixOS test driver bounds neither a VM start nor a read from a guest that stopped answering.
- The secretspec provider VM check counts the provider's flushes for one batch and holds its time within twice a floor of the same `git`, `sops` and flush work measured beside it, with the guest's root in memory.
- `docs/guides/verifying-a-release.md` records that the published 0.5.2 archive for x86_64 Linux had the same SHA-256 as a build at the `v0.5.2` tag on another machine.

### Fixed

- The secretspec provider never sends a value at or after a request's deadline: a result that reaches it late is discarded, wiped, and answered `deadline_exceeded`.

## [0.5.2] — 2026-12-14

These changes attach a prebuilt command to each release, keep a hardware key's PIN and PUK in custody before the card takes them, and run the test suite on macOS.
`Cargo.toml` reads `0.5.2`.

**Breaking** (command): `safix enroll --no-store-pin` on a card that reports its factory PIN and PUK is refused with `safix::card_custody_declined`, because the card would then hold a PIN custody does not.
**Breaking** (command): `safix enroll` for a card the person's declaration already names is refused with `safix::card_already_enrolled`, which prints the commands that repeat only the proof; `--slot <n>` asks for an additional identity on the card.
Before, a second run generated a second identity on the card.
**Breaking** (command): `safix enroll` refuses an `age-plugin-yubikey` that is not a 0.5 release with `safix::plugin_unsupported`, before the card is touched.
**Breaking** (command): `enroll` gains eight refusal codes, each raised before the first change to the card: `safix::card_option_invalid`, `safix::card_already_enrolled`, `safix::plugin_unsupported`, `safix::card_slot_occupied`, `safix::card_slot_holds_key`, `safix::card_custody_declined`, `safix::enroll_hook_unreadable` and `safix::card_record_unreadable`.
**Breaking** (command): a `SAFIX_REPO_ROOT` that reaches the repository through a symbolic link, as `/tmp/...` does on macOS, is refused by every verb with `safix::storage_path_unwalkable`, which names the link and the path it resolves to and says to set `SAFIX_REPO_ROOT` to that path.
Before, `safix import --declare` refused naming an empty component, because the root was used as given while the declaration file was found under its resolved path.
A `SAFIX_REPO_ROOT` with no link in it is used in its canonical form, and an empty one counts as unset; a working directory reached through a link, with the variable unset, works as before.
**Breaking** (`safix-core`): in `enroll::card`, `Credentials::existing` and `Credentials::generated` are removed, `State`, `state_in` and `Ykman::state` give way to `Report`, `report_in` and `Ykman::report`, and `Ykman::provision` gives way to `Ykman::apply`, which takes the `Step`s a `Report` asks for and records them in an `Applied`; `Error` gains the eight variants behind the codes above.

### Added

- Each release from 0.5.2 on attaches a prebuilt command: a static executable for Linux on x86_64 and on ARM64, and one for macOS on Apple silicon that loads only system libraries.
  Each archive, `safix-<version>-<target>.tar.gz`, holds the command, both licences, an install note and the four completion scripts, and the release carries a `SHA256SUMS` file and a build provenance attestation for each archive.
  `docs/guides/verifying-a-release.md` says how to check a download.
- The flake builds the archive as `packages.<system>.safix-release-archive`, and checks its contents, the command's version and the absence of store paths on every platform, static linkage on Linux and system-only libraries on macOS.
- The `release` workflow builds the archives on every change to their inputs without publishing; on a `v*` tag it refuses a tag whose version is not `Cargo.toml`'s or whose commit is not on `main`, then attaches the archives, the checksums and the attestations.
- Runbooks for a first nix-darwin activation and for enrolling a YubiKey, under `docs/guides/runbooks/`, with what to observe at each step and a table to record it in.
- The nushell completion script gives the evaluation behind a completion ten seconds, or the whole number of seconds `SAFIX_COMPLETION_DEADLINE` names, and then offers nothing for the names it needed.
  `safix completions --candidates` reads the variable in every shell; the bash, zsh and fish scripts set none, so they have no deadline.
- The `guide-ci` workflow runs the CI guide's steps on a GitHub-hosted runner, and the `safix-guide-ci-blocks` check holds the guide's YAML blocks identical to that workflow.
- The `safix-secretspec-walk` check drives the pinned secretspec through the secretspec guide's steps in a NixOS test.
- The macOS CI job runs the integration suite and every check built from it, and on the GitHub-hosted runner they pass.
  A test that needs the generator envelope where the machine cannot apply it is skipped by name: 25 are skipped on that runner, listed in the job summary and in `share/safix/envelope-skips` of `checks.safix-integration`, and `SAFIX_TEST_REQUIRE_SANDBOX`, which every Linux check sets, turns such a skip into a failure.
  The picker, install, process-table and secretspec provider tests run on macOS, and `checks.safix-picker` is built on every platform.
  The suite roots its fixtures at their resolved path, the keyboard-interrupt test holds the sops call open through a stand-in instead of polling for it, and the test that plants a file inside `.git` no longer races git's own background maintenance.
  When the suite fails on the macOS job, it and the checks built from it are left out, the rest are built, and the job fails once for the suite.

### Changed

- A flake that leaves out `flake.safix.enrollHook` or `flake.safix.onboardingHook` runs no hook; a hook that is declared and fails to evaluate is still refused, with `safix::enroll_hook_unreadable` for `enroll`.

### Fixed

- The management-key step names the factory key with `-m`, the form `ykman` 5.9.2 requires, and runs under the factory PIN before the PUK and the PIN change.
  Without it, `ykman` 5.9.2 refuses with "Management key required." after the PIN and PUK were changed; this was found by reading `ykman`'s source and was not observed on a card.
- A PIN the plugin refuses while it generates ends the run with `safix::card_pin_rejected`, at the cost of one of the card's retries.
- Whether a card is enrolled is judged on the committed declaration, so a run whose declaration commit did not land is finished by the next run rather than refused.
- An identity block a stopped run appended but never wired into the declaration is used by the next run, not generated again.
- The test that holds a generator fragment to its own descriptors compared nothing, on Linux as on macOS; it now lists descriptors through `/dev/fd` and fails when either listing is empty.
- The editor, process-delivery and interrupt tests that read `/proc` or ran `setsid` are made portable or name why they are Linux-only, so they run on macOS.
- On macOS, `safix generate` refuses with `safix::sandbox_unavailable` before any generator runs when the system will not apply the generator sandbox.
  Its probe now runs a do-nothing command inside the fragment's own sandbox; before, the probe passed and the first fragment failed inside `sandbox-exec` with exit 71, after the point at which a refusal must come.
- `safix upload` records owner and group 0 in the host-key archive on every platform.
  Built on macOS, the archive carried the building user's group, which the target kept on extraction; the key's mode, 0400, gave that group no access.
- The `safix::storage_path_unwalkable` refusal says that safix did not open the path, where it said nothing was read or written there, and names the whole path when it is absolute or has an empty component rather than an empty component.
- The secretspec guide is corrected from observation: `secretspec check` decrypts and records every key it checks; in a coding-agent session secretspec's own reason policy refuses a read without a reason before safix starts; secretspec prints only the error kind; the identity must be named by a file; a write through `sops://` bypasses safix's records and nothing in safix can tell afterwards; and `sops://` reads a vault document given its opaque names.
- The CI guide says the runner consumes the mask commands and shows none of them, and that a later step echoing a delivered variable shows `***`, as observed on a GitHub-hosted runner.
- The nix-darwin guide's restart example declares `restartUnits` on the entry, where it belongs; set under `safix.secrets` on the Mac it is an evaluation error.
- The hardware-keys guide describes the custody-first order and the checks that run before the card changes.

### Security

- `safix enroll` commits a generated PIN and PUK to the person's custody as a pending record before the card takes either, records each change as the card applies it, and marks the record current after the PIN.
  A run that stopped part-way is finished by the next one from that record, which generates nothing new; before, a run that stopped after the card changed could leave a PIN and a PUK that existed nowhere.
- Whether a card is factory-fresh is read from the card's own report, and only a PIN and PUK the card reports as the factory ones are changed.
  Any other card's PIN comes from custody or from one hidden prompt, so no factory default is ever tried against a card whose PIN was changed by hand.
- Before the plugin generates a key, enrollment notes the slot in the custody record, or in `$XDG_STATE_HOME/safix/enroll/<serial>` when custody does not hold the card's PIN; a run that stopped after the card made the key has that slot's identity read back by the next run instead of generating a second.
- Enrollment never generates over a key it did not note: on firmware 5.3 or later, a slot holding a key with no certificate is skipped, and refused with `safix::card_slot_holds_key` when `--slot` names it.
- On nix-darwin, `safix.enable = false` with the module still imported removes, at every activation, the launchd job and its plist, the `/run/safix` link, the host identity's age copy and every other file in the store, the store itself and `/var/log/safix-install-secrets.log`.
  When macOS will not unmount the store it is left empty and the one command that finishes it is printed; whether macOS allows the unmount has not been observed on a Mac, and the nix-darwin runbook measures it.
- On macOS a generator fragment may read its own descriptors through `/dev/fd`, read-only, as nix's own darwin build profile allows; `/dev/fd` lists only the calling process's descriptors and grants no access they do not carry.

## [0.5.1] — 2026-12-13

`Cargo.toml` reads `0.5.1`.

### Fixed

- `Cargo.lock` and `fuzz/Cargo.lock` no longer pin releases yanked from crates.io: `serde`, `serde_core` and `serde_derive` move from 1.0.229 to 1.0.230 and `pin-project-lite` from 0.2.17 to 0.2.19, so `cargo install --locked` no longer warns about them.
  Release 0.5.0 carries the earlier pins and installs with those four warnings.

## [0.5.0] — 2026-12-13

These changes let a project use safix without Nix, deliver values to a process, and read safix's reports from a program.
`Cargo.toml` reads `0.5.0`.

**Breaking** (command): reading a value now writes a record to an access log, and a read is refused with `safix::access_log_unwritable` when the record cannot be written, unless the user's own `config.toml` sets `on_failure = "warn"`.
**Breaking** (command): in a coding-agent session `get`, `view`, `edit`, `run`, `env` and `identity backup` refuse with `safix::reason_required` unless `--reason` is given.
**Breaking** (command): `safix check` reads `safix.lib.contract`, so the command and the flake module must come from the same safix revision.
**Breaking** (command): `rotate --due` checks every holder for a generator cycle before any generator runs.
**Breaking** (`safix-core`): `Error` gains variants, `check::Finding` gains `ValuelessOptional`, `PresenceUnsatisfied` and `ToolResolvedFromPath`, and `rotate::all` is split into `rotate::plan` and its execution.
**Breaking** (nix surface): a generator's `script` now defaults to the empty string, and a generator must declare either `script` or `type`.
**Breaking** (command): every verb refuses a stored path that passes through a symbolic link or into `.git`, so a tree laid out that way stops working after upgrading; see Security.
**Breaking** (command): `safix check` fails a tree that carries an encrypted file no placement names, so CI that runs `check` fails until each one is dealt with; see Security.
**Breaking** (command): the comment header of the generated `.sops.yaml` changes once, so after upgrading `safix check` and the `safix-policy-drift` check report that `.sops.yaml` differs until `safix fix` runs.
That run rewrites only the comment lines, every creation rule stays as it was and nothing is re-encrypted; no other verb is affected by the old header.
**Breaking** (command): `safix keygen --kind age` mints the kind asked for whichever `age-keygen` it finds, classic X25519 unless `--hybrid` is given.
Under age 1.4, which mints a hybrid identity when not told otherwise, a plain mint run outside the Nix-wrapped command used to produce a hybrid identity; it now produces a classic one.
**Breaking** (command): a run interrupted while sops or another subprocess runs exits with the signal's own status, 130, 143, 129 or 131, where it could exit 1 with that subprocess's failure.
**Breaking** (`safix-core`): `Workspace::absolute` and `Workspace::vault_absolute` return `Result<PathBuf>`; `enroll::pty::answering` takes the session leader and refuses without one, and `enroll::Options` gains `session_leader`; `check::Finding` gains `StrandedValue` and `StorageRootUnwalkable`.

### A `safix.toml` declaration file, read with or without Nix

A project can declare its users, entries, profiles, scopes and rotation policy in `safix.toml`.
The command resolves it in Rust, so `fix`, `set`, `get`, `list`, `check`, `run`, `env`, `import` and typed `generate` need no Nix.
A flake reads the same file through `flake.safix.declarationFile`, and the `safix-declaration-file-agreement` check holds the two resolvers to the same output over a fixture set.
The file accepts secretspec's declaration vocabulary and refuses its provider vocabulary by name.
Machines, services, groups, organizations, the vault, bridges and script generators stay Nix-only, and a verb that needs them refuses with `safix::needs_nix`.
`--profile` and `SAFIX_PROFILE` select a profile.
The reference is `docs/reference/declaration-file.md`.

### `safix run` and `safix env` deliver values to a process

`safix run --scope <s> | --only <names> | --all -- <command>` starts a command with the selected values in its environment, and `safix env` prints them as `shell`, `dotenv`, `json` or `gha`.
A selection is always required.
The values are plaintext in the child's environment and in whatever `env` writes to; `env` refuses a terminal unless `--allow-terminal` is given.
The `gha` format writes a mask line for every decrypted value, components of a composed value included, before it appends to `GITHUB_ENV`.
Identity variables are removed from the child unless `--inherit-identity` is given.
File-delivered entries are staged in memory-backed storage; on macOS that needs `--allow-disk-staging`.
A hangup or quit signal now cleans staging as an interrupt does.

### Reports a program can read

`check`, `list`, `audit`, `sync` and `rotate --due --dry-run` accept `--json`, and a refusal under `--json` is a document on standard output.
Each document names its schema, the schemas are under `schema/`, and `safix schema <name>` prints one.
Every `check` finding has a stable `safix::check::` code, and `check --explain` prints the remedy for each.

### Fourteen typed generators

An entry can declare `generate = { type = "password" }` and the other thirteen types instead of a script.
Twelve of them mint without Nix and without the sandbox; `command` and `x509_identity` need Nix.
Key types run the pinned `ssh-keygen`, `gpg` and `age-keygen`.

### `init`, `import` and `set --missing`

`safix init` writes a `safix.toml` and an identity for a project that has neither a `safix.toml` nor a `.sops.yaml`.
`safix import` reads a dotenv or JSON file, commits one entry per key, and with `--delete-source` removes the file only after decrypting what it wrote and comparing it.
It reports when the source file is in git history, where the plaintext remains.
`safix set --missing` prompts for each required entry that has no value.

### An access log and reasons

Each read of a value appends a record to `$XDG_STATE_HOME/safix/access.jsonl`: the verb, the entry, the time, the reason and whether a coding agent was detected, and never the value.
`safix log` prints it.
The user's `$XDG_CONFIG_HOME/safix/config.toml` sets the reason level and the failure mode; a repository can raise the reason level and cannot lower it or turn the log off.

### Shell completions

`safix completions bash | zsh | fish | nushell` prints a completion script, and the package installs all four.
Completion offers verbs, flags and declared names; names are cached under `$XDG_CACHE_HOME/safix/completion` with mode 0600.
The parser, the help text and the completions are generated from one table.

### A read-only secretspec provider

`safix provider` answers secretspec's provider protocol for the address `safix://<holder>`, for repositories listed in `~/.config/safix/provider-roots`.
It does not write, and each read is recorded in the access log.

### A nix-darwin module

`darwinModules.safix` installs secrets from a launchd daemon.
The store is a RAM disk that macOS may write to encrypted swap; `reloadUnits` and `neededForUsers` are refused.
The module is evaluated in the checks and has not been activated on a Mac.

### Parser property tests and fuzz targets

Each reader of untrusted bytes has a property test in the normal test run and a `cargo fuzz` target run by `nix run .#fuzz`.

### Documentation

The README is rewritten around two paths, a NixOS configuration and a project without Nix, and `docs/tutorials/first-secret-without-nix.md`, `docs/guides/ci.md` and `docs/concepts/threat-model.md` are new.
The command reference is split by verb group under `docs/reference/cli/`.

### Fixed

- The 0.4.0 notes said a raw-age entry's audience record "relocates and rolls back with its value".
  The record relocates and rolls back on its own, by the machinery that moves stamps; the vault migration test fixtures the record alone and establishes no value-and-record round trip, and the raw-age file's own relocation is unchanged by 0.4.0.
  `docs/concepts/storage-layout.md`, the `recipient-policy` spec and the test name now say so.
- The first-secret tutorial and the quickstart example could not be built: grafana requires `secret_key`, and the quickstart never set the admin password.
  Both are corrected, both are evaluated by checks, and those checks fail on any false NixOS assertion.
- `safix log` and `safix view` refuse an unknown option with `safix::unknown_option`, and that refusal no longer names `adduser`'s options for every verb.
- The help for `set`, `view`, `check` and `list` matched neither the keys nor the columns nor the commit the command makes.
- Enrollment answers a card tool's PIN prompt only once the prompt is drawn.
  On a loaded machine it could answer between the tool's progress line and its prompt, and the run ended with `safix::card_pin_rejected` for a PIN the card had not refused.
- `safix enroll` started as a session leader, as `setsid`, a service manager or a CI runner starts it, no longer exits 129 between one card drive and the next, after the card's PIN was changed and before that PIN was kept.
- On Linux, when a restart or reload hook fails after the installer publishes a new generation, the installer attempts every unit and then refuses once, saying the new values are published and naming each unit left behind with its verb and systemctl's exit status or the reason systemctl could not run.
  It used to stop at the first failure without naming the unit.
- `safix upload --to` accepts `--allow-disk-staging`, so it runs on macOS, where staging needs it; `upload --directory` stages nothing and refuses the flag.
- `safix migrate` refusals name the entry or template they are about, for example `api-token: agenix deployment does not support restartUnits or reloadUnits`, and a duplicate or overlapping output path names the path.
- `safix::document_operation` names the subprocess that failed and how it ended.
  When sops finds no identity that opens a document's data key, it also names the identity file sops was given, or the three places safix looked: `SOPS_AGE_KEY_FILE`, then `$XDG_CONFIG_HOME/sops/age/keys.txt`, then `$HOME/.config/sops/age/keys.txt`.
  The subprocess's own output is still never shown, because it can quote a value.
- A write interrupted while sops encrypts always stops before it renames anything into place, also when the signal reaches the run alone.
- `safix init` mints the kind of age identity asked for, as `keygen --kind age` does, and home-manager's `safix.identity.generateKey` mints a classic X25519 one, whichever `age-keygen` they find.
  When the tool mints the other kind anyway, `keygen` and `init` refuse with `safix::keygen_kind_mismatch` and home-manager's activation step fails naming the key file; none of them installs or appends anything.
- The `.sops.yaml` header of a project with formats other than keyed YAML, or with a PGP recipient, describes the rules that project gets: only ordinary keyed YAML uses the directory wildcard, other documents use exact file rules, and raw `.age` rules name recipients for safix and have no recipient roster to verify.
  The anchoring section is headed "path rules stay anchored at both ends".
- `flake.safix.lib.governedFiles` gains `encryptedRoot` and `readableRoot`, the trees `check` searches for stranded files, and each entry of `check --json --explain` gains `strandedIn`, the stranded files that hold an earlier value of it.
- The fuzz corpus grown by a 60-second run of every target is committed.

### Security

- Every verb refuses, with `safix::storage_path_unwalkable`, a stored path under the repository or vault root that passes through a symbolic link, into `.git`, or through an empty, `.` or `..` component.
  The refusal names the root, the path and the component, and comes before anything is minted, encrypted, written or read.
  In 0.4.0, `safix set` with `secrets` replaced by a link to a directory outside the repository had sops write the ciphertext there before `git add` refused, and the ciphertext stayed outside the repository.
  A `safix.toml` at the repository root that is a symbolic link is refused the same way, before it is read.
- `safix check` reads nothing under a storage root that is, or sits under, a symbolic link or a `.git` directory, and reports it as the failing finding `safix::check::storage_root_unwalkable`.
- Enrollment runs each card tool in a session of its own whose controlling terminal is safix's, so `ykman`'s PIN, PUK and management-key prompts reach safix.
  Before, they went to the operator's own terminal: the generated PIN was never delivered, and whatever the operator typed became the card's credential.
  When that session cannot be made, the tool is not run and enrollment refuses with `safix::card_session_unavailable`.
- `safix check` reports every encrypted file under the storage roots that no placement names as the failing finding `safix::check::stranded_value`, with what it holds and who outside the current audience can still open it, read from the file's metadata without decrypting it.
  Such a file is left behind when a grant, custody or carrier change moves an entry, and its old readers can still open the value.
  The remedy names what mints a fresh value for each entry it holds, to run first, and then `git rm` of the file, and says that removing the file does not take it out of git history.
  `safix fix` leaves such files in place.

## [0.4.0] — 2026-11-04

safix 0.4.0 takes what the upstream projects it borrows from fixed or learned between July and November 2026 — three systemd ordering fixes from sops-nix, the Vault allowlist from sops, early-user secrets and the `--check` idea from agenix, editor hardening and stale-derivation detection from agenix-rekey, clan's new deployed paths — and adds the one algorithmic capability the pinned sops already carried: hybrid post-quantum age recipients.
`Cargo.toml` reads `0.4.0`.

**Breaking** (nix surface): `safix.installer.afterUnits` now refuses, at evaluation, a service this configuration defines with default dependencies on, because the installer is ordered before `sysinit.target` and such a unit would form a cycle; `safix-install-users-secrets` no longer orders after `local-fs.target`.
**Breaking** (`safix-core`): `identity::generate_age` takes a `hybrid: bool`; `check::Finding` gains four variants and a `fails()` method, and `safix check`'s exit status follows failing findings only; the minimum rust toolchain is 1.99.
**Breaking** (migration output): the agenix target writes a `group` for every entry and no longer refuses a root-owned `neededForUsers` entry.
The survey these changes came from is `docs/notes/research/upstream-survey-2026-11.md`.

### The installer's units are ordered before the services that read them and stop cleanly at shutdown

`safix-install-secrets` now runs before `sysinit.target`, so a unit with default dependencies no longer races the installer for its secret, and it is ordered before and conflicts with `shutdown.target`, so it stops with the system rather than at the final kill.
`safix-install-users-secrets` gains the `sysinit.target` edge and keeps no shutdown edge and no `local-fs.target` edge: a userborn host with an initrd key mount produced an ordering cycle at boot through the first and at shutdown through the second, and on the second boot systemd broke the cycle by deleting the early installer's own start job.
Both units use `WantsMountsFor` for the identity paths rather than `RequiresMountsFor`, which is what looped at shutdown in sops-nix (#962) and now in safix's own reboot test; a missing key path is still refused, by safix's own preflight naming the path.
`safix.installer.afterUnits` must name units that themselves run before `sysinit.target`, and an evaluation assertion refuses a named service this configuration defines with default dependencies on.
`safix.identity.deriveHostKeys` also derives from `services.openssh.generateHostKeys`, guarded so older nixpkgs evaluate.
A tmpfs store whose kernel rejects `noswap` now falls back to ramfs rather than to a swappable tmpfs.
Whether a store is already mounted is read from `/proc/self/mountinfo` rather than from `statfs`, which reports the containing filesystem: a ramfs store is reused, a tmpfs store is reused only when it is its own mount with `noswap` in its options, and anything else — a fresh directory on a tmpfs `/run`, or an older swappable tmpfs store — gets a store mounted over it, whose covered generations stay in memory until reboot.
A new `tmpfsMachine` node in `safix-installer-vm` boots with `useTmpfs = true` and asserts the store is its own `noswap` tmpfs mount, and the ramfs nodes assert their own ramfs mount.
The `safix-installer-ordering` facts and a new userborn key-mount reboot node in `safix-installer-vm` hold each edge, and each drill's observation is recorded in `openspec/changes/harden-installer-ordering/tasks.md`.
These are the three systemd fixes sops-nix landed between f140661 and b18e01c, with the `local-fs.target` finding safix's own.

### sops is denied Vault servers by default, the card plugin ships on the wrapper's `PATH`, and macOS keygen prints the export line

Every sops child safix starts carries `SOPS_HC_VAULT_ALLOWLIST=none` unless the operator set the variable themselves, and runs that must not inherit identity material also drop `VAULT_TOKEN` and `VAULT_ADDR`.
Without it, decrypting a committed document whose metadata names a Vault server sends the operator's token there (GHSA-jgf3-f6rg-8x3h, unpatched upstream, whose default is announced to flip to `none` without a major release).
safix never reads a Vault key, so nothing is lost.
The packaged `safix` suffixes `age-plugin-yubikey` onto `PATH`, after whatever the operator's own `PATH` names, because sops runs the plugin to wrap a data key to an `age1yubikey1…` recipient and a bare `nix run` had no plugin to run after `safix enroll` had declared one.
On macOS `safix keygen` prints the `export SOPS_AGE_KEY_FILE=…` line a standalone `sops` or `clan` needs, because those default to `~/Library/Application Support/sops/age/keys.txt` when `XDG_CONFIG_HOME` is unset while safix's identity file is under `~/.config`; safix-launched sops always received the path explicitly and is unchanged.
The FIDO2 hmac-secret key is stated as out of scope for `safix enroll` in the hardware-keys guide.

### Hybrid post-quantum age recipients, and `keygen --kind age --hybrid` to mint one

`age1pq1…` recipients (X25519 plus ML-KEM-768, 1959 characters) and `AGE-SECRET-KEY-PQ-1…` identities are accepted wherever an age recipient or identity is: `safix adduser`, the recipient options, `identity backup` and `restore`, and a migration plan.
The hardware prefix `age1yubikey1` is still judged first, so a card is refused as a primary recipient as before.
`safix keygen --kind age --hybrid` mints a hybrid identity with the pinned `age-keygen -pq` and appends it to the same identity file.
A native-age (`format = "age"`) destination that mixes hybrid and classic recipients is refused before age runs, because the `age` binary refuses the mix; sops wraps each recipient separately and is unaffected.
Measured with the pinned age 1.3.1 and sops 3.13.3: one hybrid recipient adds about 4.8 KB to a document's `sops.age` list against about 0.57 KB for an X25519 one, and every reader needs sops 3.12.0 or age 1.3.0 or later.

### `safix edit` switches off vim's and nvim's persistence while a value is open

When the editor's last path component is `vim` or `nvim`, `safix edit` passes `-n` and `--cmd` with the option string agenix-rekey uses — no backup, modeline, shell temp, swap, undo, write-backup or history file — after the operator's own arguments and before the staged path.
nvim's default swap directory and shada file, and vim's viminfo, live outside the memory-backed staging root, so a default configuration escaped the shredding guarantee; `-n` is passed as well because nvim creates its swap file before the autocommand runs and that file records the user, the host and the path.
Bare `vi`, `view` and `gvim` are left alone because nvi and busybox vi reject `--cmd`, and every other editor keeps the stated limit.

### `check` reports stale derived values and SSH-tag roster drift, and `fix` skips a raw-age file whose audience is unchanged

`safix check` reports `DerivedValueStale` when a generator dependency's UPDATED stamp is later than the value derived from it, which is what `safix set`, `safix edit` and `safix sync` leave behind when they write a dependency outside a cascade; the remedy is `safix generate --regenerate <user> <dependent>`, never the dependency, because naming the dependency re-mints the value the operator just changed.
For a raw-age file, `check` reads the age header without decrypting and recomputes the 4-byte tag of each declared `ssh-ed25519` or `ssh-rsa` recipient: a missing, extra or duplicated SSH stanza is a failing `RecipientTagDrift`, an exact all-SSH match is a non-failing `RecipientRosterTagMatched` note whose text says a 32-bit tag does not establish the keys, and any X25519, plugin or `scrypt` stanza keeps the file `RecipientRosterUnverifiable`.
`check`'s exit status and closing count now follow failing findings only.
`safix fix` writes a `safix-age-audience-v1` record beside each raw-age entry's definition record — a digest of the declared audience and of the ciphertext bytes — and leaves a file alone when the record still matches, with or without `--yes`; `check` reports `AgeAudienceChanged` when the record matches the bytes but names an audience no longer declared, and reports nothing when the record is absent.
The resolver emits `audienceRecord`, and `logicalAudience` in vault mode, for `format = "age"` entries only, and the record relocates and rolls back with its value.
`safix-core` gains `base64`, `age_header` and `age_audience`; `check::Finding` gains `DerivedValueStale`, `RecipientTagDrift`, `RecipientRosterTagMatched` and `AgeAudienceChanged` and a `fails()` method; the refusal `safix::age_header_unreadable` is new.
The guide sentence that a raw age file "records nothing a reader can attribute" was wrong for SSH recipients and is corrected.

### Upstream claims refreshed: clan's deployed paths, agenix 0.18, the clan external store, and the inputs

The synthetic clan fixtures in the installer checks use clan's current deployed shape, `/run/secrets/per-machine/<machine>/<generator>/<file>` (clan-core PR #7298); safix's own derivation of host keys was unaffected because it reads `services.openssh.hostKeys`.
The agenix migration target accepts a root-owned `neededForUsers` entry and writes it as a plain `age.secrets` entry, because agenix 0.16 and later install every secret before user creation; the flag is dropped from the output and the receipt still records it.
The same target now writes a `group` for every entry, with agenix 0.18.0's own default expression when the plan names an owner and no group, because agenix 0.16.0 and 0.17.0 failed to evaluate on nix-darwin without one.
The migration guide states the agenix 0.18.0 floor, the `agenix-rules.nix` rename and its clash with the quickstart's `secrets.nix`, the sops-nix revision (311ef94) nested JSON keys need, and gains an agenix-rekey subsection.
`sync clan` commits in clan's store repository — the flake, or `CLAN_AGE_STORE_DIR` when `vars.settings.age.externalStore` is set — and the sync guide says the variable must be exported; the hardware-keys guide says that on an age-backend clan the `clan secrets users` registration grants no vars access.
Flake inputs move to nixpkgs `0bb2eed` (rustc 1.99.0, age 1.3.2, bitwarden-cli 2026.10.1, sops still 3.13.3), home-manager `095fef2`, crane `788369e`, flake-parts `ea2630b`, treefmt-nix `0d6d739` and advisory-db `6c5fedf`; `rust-version` is `1.99`, tokio moves to 1.53.3 for RUSTSEC-2026-0386, the `userbornKeyMount` VM node drops the retired `boot.initrd.systemd.enable` line, and the thirteen `assert!(…is_empty())` assertions clippy 1.99 reports take its suggested form.
The survey these changes came from is `docs/notes/research/upstream-survey-2026-11.md`.

## [0.3.1] — 2026-10-10

### Fixed

- `safix check` judges a public output by its own plaintext file rather than by the encrypted document its placement also names. An output declared `files.<name>.secret = false` has no ciphertext, so the old reading reported every one of them as valueless — minted or not — and, the generator being declared on a sibling entry, offered `safix set <user> <name>` for a value only a generator can write. A minted public output is now silent; an unminted one is one finding naming its own path under `flake.safix.storage.plaintextOutputs` and the run that writes it, `safix generate <user> <producer>`. The path is read from the placement's emitted `public` field, so the reading is correct in vault mode as well. No nix change: `flake.safix.lib.placements` already carried it.
- `safix-core`: `check::Finding` gains the `ValuelessPublic` variant. The enum is `#[non_exhaustive]`, so this is additive.

### Maintenance

- Reconcile archived OpenSpec closure records with the landed implementation, later contract replacements and verification evidence; synchronize and archive `check-judges-public-outputs`. Historical exceptions remain explicit rather than being relabelled as passing checks.
- Correct contributor documentation about Linux ARM build coverage and repair the public-output finding's Rust documentation link.

## [0.3.0] — 2026-09-21

safix 0.3.0 is the release where every kind of value, format and identity the two frameworks it replaces accept is accepted here too, where a migration can be interrupted and finished, where a value has a deadline, and where the README is one worked NixOS flake. `Cargo.toml` reads `0.3.0`.

### Recoverable migration, a picker that edits, scheduled rotation, and a quickstart

**Migration recovers its own interruptions.** `safix migrate` writes a journal at `<receipt>.journal` before it publishes anything, recording each output's path, file identity and a digest of its bytes, and removes it once the receipt lands. Each record is written before its hard link, so a process killed between the two leaves a record naming an output that was never created, which a rerun publishes rather than refuses.
Rerunning a plan whose journal still exists resumes it: recorded outputs are re-verified — identity, bytes, and for ciphertext a fresh decryption through the target identities — and kept; the rest are published. A journal written for another plan refuses naming both plans; a recorded output whose identity or bytes changed refuses by name and is neither removed nor overwritten.
`safix migrate --abandon <plan.json>` discards an interrupted run: exactly the outputs the journal records and the staging directories it names, then the journal. It refuses with no journal, with another plan's journal, or over a changed output. Sources are retained on every path.
An interrupting signal between steps rolls the migration back the way any other recoverable error does and exits 130 or 143. The verb gains the integration suite it never had: a plan fixture over real age and sops ciphertext, the rollback scenario, resumption, abandonment, the refusals and a signal drill.

**The picker edits its query and shows its work.** `safix view` keeps a caret: typed characters insert where it stands, Backspace and Delete take the character on either side, Left/Right move it, Home/End and ^A/^E jump to the ends in every encoding terminals send. Ctrl+Left and Ctrl+Right scroll the columns; the plain arrows no longer do. An escape sequence the picker does not bind is ignored instead of cancelling.
The column titles moved under the alphabetically first row, and a full-width rule carrying the pane's title separates the list from the decrypted value, with one blank line above the rule and one below the value. A terminal too short for the pane keeps the rows and their titles.
The characters each term matched are bold and underlined inside the cell they matched, and the titles of the columns the query searched are emphasised: one title for a field term, all of them for a bare term, none for an exclusion or an empty query. Lines are cut by visible width, so no emphasis is split.

**Values have deadlines.** `flake.safix.rotation.<policy>.every` declares an interval once — `<n>h`, `<n>d` or `<n>w` — and an entry opts in with `rotation = "<policy>"`; an entry naming an undeclared policy fails evaluation by name. Every resolved placement carries the policy and its interval in seconds.
`safix list` and the picker gain a `ROTATES` column: `12d 04:12:09`, `due`, or `-`. The picker recomputes it every frame, so it ticks while the picker is open, and a due row is red. A governed value with no timestamp record is due at once.
`safix check` reports every value past its deadline, naming `safix rotate` for a generator-backed entry and `safix set` for a typed one, decrypting nothing. `safix rotate <user> <name>` re-mints one value now with the cascade its dependents require; `safix rotate --due [--yes] [<user>]` re-mints everything overdue in dependency order with cascades merged, lists the due typed entries it cannot mint, and exits zero. `safix rotation set|unset <user> <name> [<policy>]` edits the policy in the entry's own declaration, parsed before staging and committed.
`safix.rotation.{enable,repository,onCalendar,environment}` on a home-manager profile installs a persistent systemd user timer running `safix rotate --due --yes` in the named repository. Off by default; the identity must decrypt without a prompt; the timer commits and pushes nothing; machines receive rotated values on their next rebuild.

**The runtime reads a real fleet again, and the suite is green end to end.** `model::Placement` accepts the `neededForUsers`, `restartUnits` and `reloadUnits` fields the resolver has emitted on every placement since the deployment work, so `safix --entry examples/plain-nix/entry.nix list` resolves instead of refusing with `safix::nix_schema_mismatch`. Nine checks the previous change left red are repaired: the installer refuses a non-symlink directory at its symlink path by name instead of failing on `EINVAL`; the user-scope identity preflight states its ordering remedy and its limit again; `identity backup pgp` stages its verification keyring under a 23-byte name, because GnuPG binds its agent socket inside the home when no `/run/user/<uid>` exists and `sun_path` is 108 bytes — a home longer than 83 bytes could not start an agent; the vault fixture configures a git author; and the stale manifest snapshot and structural literals follow the fields the modules now emit.

**The README is a quickstart and the manual moved to `docs/`.** `README.md` walks one plain NixOS flake end to end — a person, a host, a service, a generator, a rotation policy, a template, a home profile — with every nix block lifted from `examples/quickstart/`, which one check evaluates as a real host and home profile and another diffs byte for byte against the README's fences. `docs/` carries the tutorial, the guides (including unattended hosts, inspectable recipients, what to do after removing access, rotation, migration recovery and flake-parts), the concepts, and the reference for every verb, option, refusal code, environment variable and the migration plan schema, each documented once.

### Byte-preserving formats, deployment and key custody

- Preserve non-UTF-8 and intentional empty values through Safix storage, reads, generators and installation. Keyed YAML/JSON uses an explicit byte envelope; text-only formats and destinations refuse unrepresentable values before mutation.
- Support raw age and SOPS YAML, JSON, dotenv, INI and binary, with explicit age, SSH and GnuPG identities. Generated policy keeps recipient kinds in one audience rather than introducing a threshold. Raw-age rosters remain explicitly unverifiable.
- Add runtime templates, whole-document installation, protected early-user stores and checked user-service hooks. Early installation precedes legacy users, systemd-sysusers and userborn; hooks run only after publication and never during a dry run.
- Add `migrate <plan.json>` with independent target decryption, exact-byte verification, non-overwriting output, retained sources, consumer declarations and value-free receipts. Safix, sops-nix and agenix targets reject metadata they cannot express. Multi-file publication is not crash-atomic.
- Add standalone age and modern GnuPG key creation, upstream pinentry, independently encrypted backup and non-overwriting restore. GnuPG recovery verifies every private primary/subkey and rejects fingerprint or keygrip collisions and incomplete hardware-stub exports.
- Preserve native SOPS identity environment precedence for ordinary operations; isolate identities during installation, migration, enrollment proof and recovery verification.
- Keep unchanged SOPS writes idempotent and preserve unrelated encrypted leaves during keyed updates.
- Wait for printed PIN prompts before answering; delayed echo restoration and closing newlines no longer masquerade as retries.
- Refuse opaque raw-age enrollment before touching a card unless `--trust-declared-recipients` explicitly authorizes the declared audience. Extra governed age files use the same covering-directory audience as drift checks.
- Refuse GnuPG backups that omit orphaned private components or share private encryption material with the recovery identity.
- Remove wording-only reporter/help snapshots and the unused `insta` dependency. Behavioral regressions and real-tool/VM checks remain the compatibility evidence.

### Fields on the far side of a mapping, one judge, and one reserved-word list

A mapping's far side now declares what the entry carries beside its value: `fields.username`, `fields.url`, `fields.notes` and `fields.tags`.
Each is either a literal — a bare string, written in a declaration that is evaluated into the world-readable nix store and therefore not a secret — or `{ entry = "<name>"; }`, naming another entry of the mapping's own person, decrypted when the mapping is converged and never at evaluation.
The submodule is `modules/flake/safix/fields.nix` and it sits on the far side only, never on `safix`: a safix entry is a file, a key inside it and an audience, with no slot for a url and nowhere to hold a second authoring surface beside the declaration that already carries one.
A clan mapping declares no fields at all, because a clan var is a file's bytes and clan's own command offers no field beside it.

**BREAKING**: `flake.safix.keepassxc.mappings.<id>.kdbx.username` is gone.
It is not aliased and there is no deprecation window: `kdbx.fields.username` is the same field with the same meaning, and a declaration still spelling the old name fails with the module system's own "unknown option" sentence naming `kdbx.username` — a better error than any shim would produce.
The runtime half refuses it on the same footing, because `crates/safix-core/src/model.rs`'s structs deny unknown fields, so there is no half-migrated state to land in.

```nix
kdbx = { path = "alice/grafana"; username = "alice@example.com"; };      # before
kdbx = { path = "alice/grafana"; fields.username = "alice@example.com"; };  # after
```

Each target declares, per field, whether it can carry the field at all and over which channel, and refuses what it cannot — in both halves, evaluation and runtime, the way `Mode::pulls` is already refused in both.
keepassxc carries `username`, `url` and `notes` in an argument vector and cannot carry `tags` at all: `keepassxc-cli`'s `add` and `edit` have no tags flag and no custom-attribute write, so a declared tag is refused rather than accepted and dropped.
An `{ entry = … }` source is refused for every keepassxc field, because the resolved value is a secret and this target's only channel for a field is an argument vector, where a secret value may not travel.
Two refusal codes carry both: `safix::field_unsupported` and `safix::field_source_in_argv`, each naming the target and the field, the second naming the entry to edit as well.

Convergence widened from "the values differ" to "the values differ or the declared fields differ".
`safix sync keepassxc` gained two report words, `fields updated` — the value already agreed and the declared fields were written — and `fields diverged` — the declared fields differ and this mode does not write them.
`safix audit keepassxc`'s comparison gained a fourth outcome, `fields diverged`, beside `agreeing`, `diverged` and `unjudgeable`.
A value divergence dominates a field divergence, so a mapping whose value and fields both differ is `conflict` or `updated` and never `fields diverged`.
A field divergence names the fields and never their contents — a note may itself be sensitive, and an entry-sourced field is a secret — and it moves the exit status on the same footing as a value divergence, because a declared field that is not there is a declaration that is not true.
The fields read is its own narrower invocation, without `--show-protected` and without `Password`, issued only for a mapping that declares a field, so a value cannot return on that pipe by construction and a mapping declaring no field issues exactly the argument vector it issued before.

**BREAKING** for a consumer holding a mapping named `pass`, `bitwarden` or `1password`: those three ids are now refused, on both mapping modules, beside the existing `clan`, `keepassxc` and `all`.
All six land before three of the targets that will answer to them exist, so that those three changes consume a settled list rather than moving the same equality check three times.
`modules/flake/safix/reserved.nix` is the one declaration of the list, `crates/safix-core/src/bridge.rs`'s `RESERVED_MAPPING_WORDS` is the runtime's copy, and the new `checks.safix-reserved-words` holds the two equal.
`op` is deliberately not reserved: one spelling per target, and `1password` is it.

`crates/safix-core/src/endpoint.rs` is new and states what a far side is asked — unlock, read, write, list, capabilities — and nothing else.
The three-way decision a two-way convergence rests on is written once there as `endpoint::judge`, and both targets reach it: `sync::two_way` and `bridge_sync::judge` were line-for-line the same decision over two different far sides and are deleted rather than wrapped.
Every refusal only one far side can raise stays outside that contract and is documented as belonging to it.

No dependency was added, `Cargo.toml`, `Cargo.lock` and `deny.toml` are unedited, and no new crate reaches the graph.

`README.md`'s sync chapter carries the `kdbx.fields` spelling, landed by `rewrite-readme-and-examples`, which owns that prose.

### A third sync target: the operator's `pass` store

`safix sync pass` and `safix audit pass` converge declared safix entries with entries in the operator's `pass` store, bare or with `pass` as the target keyword.
The option root is `flake.safix.pass`: `store` (`str`, default `"~/.password-store"`) and `mappings.<id> = { mode; safix = { user; name; }; pass = { path; fields; }; }`.
`store` is a string rather than a nix path, for the reason `keepassxc.database` is one — a path is copied into the world-readable store on every evaluation — and for a second: a path stringifies to a root-dependent absolute value, which reddens `safix-examples`, the check that compares the flattened `flake.safix.lib.*` records field-for-field between two examples evaluated under different roots.
It carries a default where `database` cannot, because the tool itself has one; the leading `~` is expanded by the runtime, because evaluation has no home to expand against.
`path` is the entry path inside the store, with no leading slash and no `.gpg` suffix, and there is no group option: a `pass` path is already absolute within the store.

Four modes, named by their endpoints: `safix-to-pass`, `pass-to-safix`, `two-way` and `backup`.
No mode deletes an entry on either side, and `pass rm` is never run.

The record layout is safix's own, because the store fixes no metadata schema — its convention is that the value is the first line and further information follows it, and the `login:`/`url:`/`notes:` spellings are the ecosystem's rather than the tool's.
A write emits the value's bytes, then — only when at least one field is declared — one blank line, then one `login:`, `url:`, `notes:` or `tags:` line per set field in that order, with `tags` joined by `", "`; a read takes the field block to be the trailing run of such lines, consumes one blank line before it as the separator, and takes every byte above it as the value, verbatim, so a record safix wrote with no field is indistinguishable from one written by hand and `pass -c` still copies the value.
The one ambiguity is documented rather than refused: a *value* whose own trailing lines are spelled like fields reads back as fields, and safix's own writes stay out of that case because they always emit the separator.

This is the one target that carries all four fields, because the whole record body crosses on standard input — so `Error::FieldUnsupported` and `Error::FieldSourceInArgv` are unreachable here, which a unit test over `capabilities()` holds rather than a sentence, and an `{ entry = "<name>"; }` field source is admissible on every one of the four.
A value carrying newlines is written and read back byte-identically, a trailing newline included: `Error::ValueSpansLines` is not raised and `Secret::without_one_trailing_newline` is not applied, because both exist for `keepassxc-cli`'s own one-line value channel rather than for secrets.

A `two-way` mapping's last agreement is a companion entry beside the mapped one, `<path>.safix-sync-state`, under the shared `safix-sync-v1` tag, written as its own second write strictly after the value's — so a run interrupted between the two leaves the older memory and the next run reports a conflict rather than overwriting the newer value.
Evaluation refuses a declared path carrying that suffix, and each mapping accounts for its own companion, so a mapping's memory is never reported as an entry nothing declares.

There is no unlock step and no passphrase prompt: `pass` shells to gpg, and the unlock belongs to the ambient `gpg-agent`.
Before any mapping is read, a declared store that is not one — absent, or carrying no `.gpg-id` — refuses the run.
A decrypt the agent declined is its own refusal carrying gpg's words, told apart from an absent entry, which is answered from the store's own `*.gpg` names rather than from an exit status.
`SAFIX_PASS` (default `pass`) names the command, in the shape `SAFIX_KEEPASSXC_CLI` has.

Five new refusal codes, each with its own prose and two accepted snapshots: `safix::pass_unavailable`, `safix::pass_locked`, `safix::pass_command_failed`, `safix::no_pass_store` and `safix::pass_entry_absent`.
`Error::StoreLocked` is deliberately not reused: its prose is about a database password and a terminal safix could have asked on, and printing it at an operator whose agent declined would name a remedy safix does not own.

New check attributes: `safix-pass` and `safix-pass-drill` in `modules/flake/checks/pass.nix`, thirteen per-test `safix-pass-*` integration checks, `safix-pass-cli`, and `safix-pass-refusals` in the record a consumer's own `safixChecks` call returns.
No existing check attribute was renamed or removed.
`safix-pass-cli` is linux-only, and the guard is a claim rather than a convenience: it drives the real `pass` over `pkgs.pass` and `pkgs.gnupg` against a store it mints in its own `GNUPGHOME`, and the nixpkgs derivation for `pass` disables its own insert, show, edit and reencryption tests on darwin.
It is the one far side of a sync mapping any check of this repository drives for real, because `pass` is free-licensed and needs neither a network nor an account.

**BREAKING** for a consumer holding a mapping whose id is the word `pass`: that id stops evaluating, on every mapping module, because `sync` and `audit` read it as a target keyword.
The reserved list itself — `[ "clan" "keepassxc" "pass" "bitwarden" "1password" "all" ]` — landed in the `extend-bridge-fields` entry above, which this change depends on and only consumes; this is the change that makes the word mean something.

No dependency was added: the transport is a subprocess over `std::process::Command`, the shape `crates/safix-core/src/clan.rs` and `store.rs` already have, so `Cargo.toml`, `Cargo.lock` and `deny.toml` are unedited.

`README.md` documents all five targets in one chapter, landed by `rewrite-readme-and-examples`, which owns that file in this programme — there is no pass section here to go looking for.

### A fourth sync target: the operator's Bitwarden vault

`safix sync bitwarden` and `safix audit bitwarden` converge declared safix entries with items in the operator's Bitwarden vault, bare or with `bitwarden` as the target keyword.
The option root is `flake.safix.bitwarden`: `server` (`nullOr str`, default `null`) and `mappings.<id> = { mode; safix = { user; name; }; bitwarden = { folder; item; fields; }; }`.
An item is addressed by folder and name — `folder = null` meaning the vault's root — and never by the vault's own item identifier: an identifier says nothing a reviewer can check, is not what the person holding the item sees, and is reissued when a vault is exported and re-imported, so a declaration written against one silently stops naming anything.
The address resolves at run time and is memoised for the run; it is the address every report and every refusal names, and it is not an argument any command takes.
`server` is optional and its absence is not a refusal: a client an operator logged into already knows its server, so an undeclared one is a working configuration rather than a missing declaration.
A declared URL is checked against the one the unlocked client reports and a difference refuses the run before any side is read; safix never runs `bw config server`, because pinning the client's server is the operator's own act.

Four modes, named by their endpoints: `safix-to-bitwarden`, `bitwarden-to-safix`, `two-way` and `backup`.
No mode deletes an item on either side.

**The credential-channel invariant is narrowed here, deliberately and in one place.**
It was: no secret value in any argument vector or any environment, on any invocation, asserted unconditionally by the card stand-in over every record.
It now reads: no master password and no mapped value in any argument vector or any environment, on any invocation; the session key in the environment of the invocations that need it, and in no argument, no file safix writes, and no output path.
The narrowing is forced rather than chosen: `bw` takes its session key as `--session <key>` in argv or as `BW_SESSION` in the environment and offers no third channel, and an argument vector is readable by every process on the host through `/proc/*/cmdline` where an environment is readable by the same uid and root alone.
So the key is placed in the lesser exposure rather than in none, the run ends with `bw lock` which invalidates it, and `crates/safix/tests/bitwarden.rs`'s `the_session_key_is_in_the_environment_and_nowhere_else` is what holds the narrowed claim over every recorded invocation rather than this paragraph.
The master password itself stays on a pipe: one hidden prompt, then `--passwordfile /dev/stdin`, measured against `bitwarden-cli` 2026.8.0 at this flake's pin to be a stream read rather than a `stat`. `--passwordenv` is not used under any outcome, because it would move the credential that outlives the run into an environment.

One `bw sync` runs per run, after the unlock and before the first read, and a failed one refuses every mapping on this target rather than warning: the client's read commands answer from a local copy that may predate another device's change, so a comparison against a stale copy would report agreement that is not there and `backup` would write into an item that already holds a value.

A `two-way` mapping's last agreement is a hidden custom field of the mapped item itself — `{ name = "safix-sync-state"; type = 1; }`, carrying the same `safix-sync-v1 <fingerprint>` line every other target records — written in the same item write as the value.
So this target reserves no item name, has no reserved-name refusal, and cannot report a mapping's own memory as an item nobody declared.
The companion object the keepassxc target uses exists only because `keepassxc-cli` 2.7.12 can write no custom attribute on any verb; Bitwarden can write the field, and copying the workaround would have imported a reserved suffix, an evaluation refusal and a lingering-companion report shape to reproduce a limitation that is not here.
Because one write carries both, there is no window in which the memory describes a value that was not written — the ordering the keepassxc and `pass` targets have to insist on does not arise.

`bw edit item` replaces the whole item, so every write is a read–modify–write: the item is fetched, the value, the declared fields and the memory are set on that object, and the whole object goes back.
A `totp`, a second URI, or somebody's own custom field therefore survives a value repair.
The payload crosses as base64 JSON on standard input, encoded in process — no `bw encode` child, and the documented positional `<encodedJson>` form is never used, because a payload carrying a value in an argument vector is what the invariant above forbids.

Three fields are carried and one is refused: `username` becomes `login.username`, `url` becomes the first entry of `login.uris`, `notes` becomes the item's own top-level note, and a declared `tags` is refused **at evaluation**, naming the mapping, the target and the field.
Bitwarden genuinely has no tag concept — a folder is a single placement and a collection is an organizational permission boundary, so neither is a label — and declaring two tags cannot put an item in two folders, so accepting the declaration would mean either dropping it silently or doing something the declaration did not say.
Because this target's fields travel standard input, an `{ entry = "<name>"; }` field source is admissible on all three and `Error::FieldSourceInArgv` is unreachable here, which the capability table states positively rather than leaving as an absence.
A value carrying newlines crosses whole: `safix::value_spans_lines` is a property of `keepassxc-cli`'s one-line entry password and not one this target inherits.

Seven refusal codes are new, each with its own prose and two accepted snapshots: `safix::bitwarden_unavailable`, `safix::bitwarden_locked`, `safix::bitwarden_command_failed`, `safix::bitwarden_server_mismatch`, `safix::bitwarden_item_ambiguous`, `safix::bitwarden_item_absent` and `safix::bitwarden_stale`.
`safix::bitwarden_locked` tells a locked client apart from an unauthenticated one, because safix unlocks a vault and never logs one in.
`safix::bitwarden_item_ambiguous` refuses an address more than one item answers to and picks between them by nothing — not recency, not an identifier's order — because a vault legitimately holds two items with one name and a mirror that chose would converge a person's secret with whichever one sorted first.
`safix::unknown_sync_mapping` and `safix::sync_source_empty` are reused rather than twinned per target.

Evaluation refuses five things, and `checks.safix-bitwarden`, `checks.safix-bitwarden-refusals` and `checks.safix-bitwarden-drill` hold them against their literal sentences: a mapping whose safix side does not resolve, a pull-capable mapping onto an entry a generator also produces, two mappings naming one item, a mapping whose id is a word `sync` and `audit` read as a target keyword, and a declared `tags`.
Sixteen behavioural checks are new — `checks.safix-bitwarden-{locked,unauthenticated,server,stale,ambiguous,absent,argv,session,edit,two-way,conflict,multiline,tags,audit,lingering,fields}` — plus `checks.safix-bitwarden-suite`, which runs the target whole and is the only thing that runs the seven claims no per-mode entry names.
No existing check attribute was renamed or removed.

**BREAKING** on the nix surface, in two ways, both consequences of the target existing rather than of anything being renamed.
First, `flake.safix.bitwarden` is a new option block: a consumer who set no such option is unaffected, and a consumer who had an unrelated `bitwarden` attribute under `flake.safix` is now typechecked against this one.
Second, `safix sync` with no target named now converges bitwarden mappings too — a consumer who declares them and expects `sync` to mean the targets they had gets one more in the same run.
No existing option is renamed or removed by this change.

**The absence of a real-binary check is recorded rather than silent.**
No check of this repository runs a real `bw`: `login` registers a device against an account, every path to a session goes through it, and a `nix build` has no network.
So the stand-in `crates/safix/tests/support/bw-stub.rs` is the only client any check drives, `modules/flake/checks/bitwarden.nix`'s header states the absence where the structural checks live, and that header also states what the stand-in cannot establish — that the argument vector means to the real client what safix thinks it means.
The deferred alternative is a NixOS VM node against `services.vaultwarden`, and it is not minted here because the upstream `nixos/tests/vaultwarden.nix` has its own `bw login`/`sync`/`list` assertions commented out, so adopting its shape would produce a check whose green means nothing was measured.
What would unblock it is one measurement: that `bw login --apikey` followed by `bw unlock` completes against a local vaultwarden with snakeoil certificates.
Measured toward it on 2026-09-16 against the pinned client, out of its shipped bundle: `login --apikey` exists and reads `BW_CLIENTID`/`BW_CLIENTSECRET` from the environment, and the bundle carries no TLS-trust override of its own, so a snakeoil certificate would have to be trusted through node's own environment.
The end-to-end handshake itself was **not** measured — it needs a booted node rather than a bundle read — and no VM check is minted on the strength of the two reads that were.

No dependency was added: the transport is a subprocess over `std::process::Command`, the shape `crates/safix-core/src/clan.rs` and `store.rs` already have, so `Cargo.toml`, `Cargo.lock` and `deny.toml` are unedited and `bitwarden-cli` never enters the flake's closure.

`README.md` documents every target in one `## Syncing to other stores` chapter, owned by `rewrite-readme-and-examples` in this programme, and the bitwarden subsection is that change's to place — there is no bitwarden section here to go looking for.
One gap is recorded rather than papered over: none of that prose is machine-checkable, and inventing a prose-counting check to pretend otherwise is refused, so what holds the documentation honest is review and the option descriptions the module itself carries.

### A fifth sync target: 1Password, on a command no check of this repository may run

`safix sync 1password` and `safix audit 1password` converge declared safix entries with items in the operator's 1Password vaults.
The option root is `flake.safix.onepassword`: `account` (`nullOr str`, default `null`) and `mappings.<id> = { mode; safix = { user; name; }; onepassword = { vault; item; fields; }; }`.
`vault` and `item` are required plain strings rather than nix paths, for the reason `keepassxc.database` is one — a path is copied into the world-readable store on every evaluation — and for a second this option has: a root-dependent absolute string makes the two `safix-examples` consumers resolve the same projection to two different values.
`vault` carries no default because a service account cannot reach a built-in Private, Personal or Employee vault at all, so a default would be a value that fails for the most likely automation posture.
`account` is optional and its absence is not a refusal: `op` resolves its own default account and a service-account token names one implicitly, so an undeclared account is a working configuration rather than a missing declaration.

The four mode words are `safix-to-1password`, `1password-to-safix`, `two-way` and `backup`, with the semantics every other target's modes already have and no deletion in any of them.
The target keyword is `1password` and only `1password`: `op` is the name of the program the runtime invokes, selectable through `SAFIX_OP`, and is accepted as a target keyword nowhere.

Every value and all four declared fields cross on the standard input of the command that carries them, as one JSON item payload; no `field=value` assignment statement is ever spelled, because 1Password's own documentation states such a statement is recorded in shell history and can be visible to other processes.
So this target declares all four fields on one channel, and a field sourced from another entry is admissible on every one of them — the asymmetry against keepassxc, whose `url` and `notes` are argument-bound and whose `tags` cannot be written at all, which is why a per-target capability table exists rather than a shared default.
A declared `url` becomes the item's own `urls[]` autofill website rather than a `url`-typed custom field, because 1Password's documentation is explicit that the field type is not what autofill reads.

A `two-way` mapping's last agreement is a `CONCEALED` custom field of the mapped item itself, named `safix-sync-state`, carrying the same `safix-sync-v1 <fingerprint>` line the keepassxc target records.
So this target reserves no item name and has no reserved-name refusal: the companion object keepassxc needs exists only because `keepassxc-cli` cannot write a custom attribute on any verb, and `op` can.
An unreadable or unrecognised recorded state is treated as absent, which converts the mapping to bootstrap semantics rather than to a refusal.

A write onto an existing item is a round trip through that item's own JSON: only the value, the declared fields and the recorded state are replaced, and every other member survives.
1Password's documentation carries an explicit danger that an item edited from a JSON template loses the passkeys on it, and safix cannot reach that outcome because it never sends a template — so there is no refusal about passkey-bearing items and an ordinary login item carrying one stays mappable.

A failure against the service on one mapping refuses that mapping and does not end the run, so the report is complete over the declarations whatever happened and the run exits non-zero.
Five refusal codes are new: `safix::onepassword_unavailable`, `safix::onepassword_signed_out`, `safix::onepassword_command_failed`, `safix::onepassword_item_absent` and `safix::onepassword_vault_absent`.
`safix::unknown_sync_mapping` and `safix::sync_source_empty` are reused rather than twinned per target.

Evaluation refuses four things, and `checks.safix-onepassword`, `checks.safix-onepassword-refusals` and `checks.safix-onepassword-drill` hold them: a mapping whose safix side does not resolve, a pull-capable mapping onto an entry a generator also produces, two mappings naming one item in one vault, and a mapping whose id is a word `sync` and `audit` read as a target keyword.
Ten behavioural checks are new — `checks.safix-onepassword-{sync,argv,multiline,round-trip,signed-out,refusals,partial,two-way,leftovers,audit}` — driven against the stand-in `crates/safix/tests/support/op-stub.rs`.

**BREAKING** for a consumer holding a mapping named `1password` on any target: that id stops evaluating, with the sentence every other target already gives for the same collision — "flake.safix.\<target\>.mappings.1password is named '1password', which sync and audit read as a target keyword rather than a mapping name".
The remedy is to rename the mapping; the word was reserved by the change that landed the six-word list, and this change is what makes it a target keyword in fact.

Two absences ship deliberately.
No check of this repository drives a real `op`, and none ever will: `_1password-cli` at this flake's pin is unfree, so naming it from a check, a package or a development shell makes evaluation fail for every consumer who has not allowed unfree packages; there is no self-hostable 1Password server to point a sandboxed node at; and every authentication path needs the network, which no `nix build` and no hermetic VM node has.
Each ground alone is sufficient and none of them expires, which is why the flake references that package from nowhere and why the absence is written into the declaring module, the transport and the specification rather than left to be inferred from a missing file.
And there is no value-shape refusal for this target — no analogue of `safix::value_spans_lines` — because the standard-input payload carries a multi-line value whole; that refusal is a `keepassxc-cli` limitation rather than a truth about secrets, and the capability states the difference positively so nobody adds it back by analogy.

No dependency was added for any of this, and no new crate reaches the graph.

### `README.md` is rewritten, and contributor-facing status moves to `CONTRIBUTING.md`

`README.md` is written from scratch against a fixed chapter outline, in the order a reader meets the tool: install, the model, declaring, subjects, generators, verbs, syncing, where files go, profiles, fitting it to an existing tree, the opinions, the file map.
Every subcommand arrives as one row of one table, stating what it does, what it reads, what it writes and whether it needs a terminal — `install` included and marked as the one an activation runs rather than a person.
No sentence counts the subcommands or the sync targets, which is what the four disagreeing counts and the six "two targets" sites were.
The two target chapters became one `## Syncing to other stores`, with the mapping shape, the modes, the conflict rule, the sync-state memory, the never-delete rule and the field surface stated once, and one same-shaped subsection per target under it.
"Narrowing an audience does not retract what an old recipient already holds" and "safix reads no option outside its own namespace" are each stated once and cross-referenced from everywhere that restated them.
No check of this repository's own suite is named in it: a check name is contributor evidence, and `nix flake check` prints the names itself.

**BREAKING** for a reader, not for an evaluation: `## Status` is gone from `README.md` and is now `CONTRIBUTING.md`'s `## Where the suite stands`, with the platform conditions kept and the statement that a skipped check is not a passing one.
`CONTRIBUTING.md` also gains `## Keeping the README honest`, carrying the three commands that hold the prose contract — no check name in the body, no sentence over forty words, no count of verbs or targets — and why each is a command a contributor runs rather than a flake check.

`examples/README.md` is rewritten against what the checks actually read, and every coverage claim it makes now names the assertion that holds it.
Two of its statements were false and are gone: `entry.nix` reaches `mkVault` by importing `lib/` and supplying its own `lib`, never through `builtins.getFlake`, and `examples/dendritic/flake.nix` is read by no check as nix — it is read as text, for the assertion that it names no module path by hand.
No option, default, verb or refusal changed, so nothing here is a migration note.

### The examples declare the whole namespace, at both scopes, with coverage held by a check

`examples/plain-nix/fleet.nix` and `examples/dendritic/modules/` declare every feature of the declaration surface rather than seventeen of them: a grant to the owner of a machine, a grant to an organization, a legal `perHost.<h>.add`, a `perTag` `force`, machine, service and nested-group members, a second silo group, a delegation with both consenting sides, a recovery recipient, an entry `mode`, an entry `path` that is a function of the consuming configuration, generator `prompts`, `dependencies`, `validation` and `network`, a public output, `extraGovernedFiles`, and a mapping for each sync target whose options exist.

`examples/profiles/` is new: a NixOS system profile serving the machine `deck`, a home-manager profile serving `alice`, and a storage-and-vault overlay, all three over that one fleet.
It is the first worked example of `safix.enable`, `safix.lib`, `safix.user`, `safix.machine`, `safix.hostname`, `safix.tags`, `safix.secrets`, `safix.identity.*`, `safix.identityPreflight` and `safix.installer.*` in this repository, and the new `checks.safix-examples-profiles` evaluates both profiles for real — a `nixosSystem` and a `homeManagerConfiguration` — and compares what each resolves against literals.
It is a second check rather than a field of the first because what a profile resolves is a materialization under a scope: an entry's `mode` and its `path` are not placement fields, and `path` cannot be serialized at all, so all three are invisible to a comparison over the pre-scope projection.

Three defects in `checks.safix-examples` are fixed.
The hooks were compared with themselves — one file supplied both operands — and are now each consumer's own declaration compared against the other's, with one literal row holding that the onboarding hook carries its fixture's text and that the enrollment hook is null, so both sides losing a hook fails instead of comparing empty to empty.
`examples/dendritic/flake.nix` no longer names its module files one by one: it reads its own module directory, the way the check already did, and the check asserts the file contains no path under `modules/`, naming the offending line — so the hand list cannot come back and cannot silently shrink.
Every compared field now passes through one elision that replaces a leading example root with `<example-root>` and nothing else, which is what lets both examples declare `bridge.clanFlake` against their own tree; a general store-path elision was refused, because a store path appearing where one is not expected is itself a finding.

The compared set is no longer ten chosen fields but every attribute the runtime reads that serializes, adding `subjects`, `vaultDeclared` and `vaultCreationRulesText`, with serializability stated as the criterion and the function-valued exclusions named beside it.
Beside it the check gained `coverageProbes`, one literal row per feature family: a comparison between two consumers holds that they agree and stays green when a feature is deleted from both, which is the failure this repository had no way to see.

No option, default, verb or refusal changed.

### The picker is drawn bottom-up, searched the way a password database is, and remembers itself

`safix view` and the nameless `safix edit` draw their list from the bottom of the terminal upwards.
The key help is the last line — `Enter choose · Esc/^C cancel · ↑↓ move · ←→ scroll · Tab columns · ^P preview` — the query is above it, the value pane above that under the title `── Decrypted Value ──`, and the table above that with its header on top.
The rows run in reverse alphabetical order, so the alphabetically first entry is the bottom row, against the query being typed, and the cursor starts on it.

The key map is closed: `Enter` chooses, `Esc` and `^C` leave, the vertical arrows move, the horizontal arrows scroll the columns without ever leaving or wrapping, `Tab` shows and hides the `FILE` column, `^P` shows and hides the value pane, and `Backspace` edits the query.
Every other byte sequence is consumed and does nothing, escape sequences included: a sequence is now parsed to its end, so a function key, `Home`, `End`, `Delete` or a page key can no longer leave its tail in the query, and neither `^D` nor `^N` ends a run or moves a cursor any more.
`^P` was "up" and is now the preview toggle; a suppressed pane still issues no decrypt at all.

The subsequence ranking is retired, and with it the reordering a query used to do under the cursor.
Narrowing is KeePassXC's syntax over the whole row: whitespace-separated terms, `"two words"` as one term, all of them ANDed, each optionally naming a column (`name:`/`n:`, `origin:`, `shared:`, `generator:`, `key:`, `created:`, `updated:`, `file:`) and optionally modified — `!` excludes, `+` matches the whole cell including its case, `*` reads the term as a regular expression, and `*`, `?` and `|` compile to an anchored whole-cell pattern.
A regular expression that does not compile matches nothing rather than refusing the frame, because every prefix of one being typed is a query the picker has already been asked to answer.

`safix list` and the picker both gained the two stamp columns: `CREATED` and `UPDATED`, read from the record beside each value and rendered `dd/mm/yyyy hh:mm(am|pm)` in local time, `-` for a value written before that record existed.
The offset is read once per run from `date +%z`, and UTC where there is no `date` to ask or its answer does not parse; there is no timezone database and no dependency that carries one.
The picker's default column set is `NAME ORIGIN SHARED GENERATOR KEY CREATED UPDATED` with `FILE` behind `Tab`, and `safix list` prints all eight — one row builder, as before.

Colours, each of them a fact: the decrypted value is green, the row of the entry this user chose last is yellow, the row with the greatest `created` stamp is cyan, an empty cell is dim, the header is bold, and the cursor is reverse video over whatever colour its row has.
Attributes are reset at every line end and on the way out.

Three things are remembered between runs in `${XDG_STATE_HOME:-$HOME/.local/state}/safix/picker.json`, created `0600`: whether the pane was showing, whether the extra column was, and the last name chosen per user.
It is written on every toggle and on every choice, and a file that does not parse is ignored and overwritten rather than refused — nothing in it is declared anywhere, and the worst outcome of ignoring it is one keystroke.

`safix::selection_cancelled` no longer carries a paragraph.
Leaving a picker exits 1 and names the outcome and nothing else; what the paragraph explained — the terminal is back, nothing was written, nothing decrypted was kept — is in `README.md` and in `safix view -h`, which is where somebody reading about the verb is rather than where somebody who has just pressed escape is.

### Every value records when it was created and when it last changed

The resolver emits `stampRecord` on every placement, beside `definitionRecord` and computed the same way: `<generatorRecords>/<owner>/<name>.stamps` for an owned entry, `<generatorRecords>/shared/<audience>/<name>.stamps` for a shared one, and one opaque `state/<hash>` name in vault mode, hashed under its own `stamps` tag so a stamp and the definition record beside it cannot collide.
`logicalStamp` rides along beside `logicalRecord`, non-null only in vault mode, and is what makes a stamp relocate and roll back with the value it dates.
A declared name is `[a-z0-9][a-z0-9_-]*`, so no name can end in `.stamps` and the suffix needs no injectivity argument of its own.

`safix_core::stamps` is a new module: `Stamps { created, updated }` as unix seconds, `read` answering `None` for an entry that has no record, and `touch` writing one line — `v1 created=<epoch> updated=<epoch>` — through the same candidate-beside-target and rename the definition record is written through.
`set` and `generate` stamp what they wrote, and the stamp is named in the same commit as the value, so a value and its dates land together or not at all.
`set` stamps only when the value actually changed: re-setting the identical value is still the "unchanged" case that commits nothing, so `updated` dates the last change to a value rather than the last run of the command.

Every value written before this record existed has none, and that reads as no dates rather than as an epoch or a refusal.
A record that exists and does not parse is the opposite case and is refused, `safix::stamp_record_unparsable`, naming the path: silence there would mint a fresh `created` over a value that plainly has one.

`flake.safix.storage.generatorRecords`' description now says what its tree holds — every per-value plaintext record, the definition digest and the created/updated stamp, neither carrying a value — and the no-catch-all check gains two probes, `<root>/UNCLAIMED/x.stamps` and `<root>/shared/UNCLAIMED/x.stamps`, so a recipient rule reaching the stamps is reported rather than only one reaching the digests.

### **BREAKING** (nix surface): safix owns its installer and declares no sops-nix input

safix declares no sops-nix input.
`nix flake metadata` shows no `sops-nix` node in the lock at all; the root flake's own input set is `advisory-db`, `crane`, `flake-parts`, `home-manager`, `nixpkgs` and `treefmt-nix`.
`sops` the binary is unchanged and still performs every encryption and decryption as a subprocess: the document format, its MAC, its IV-reuse rule and its key wrapping remain upstream's.

The secret-entry type is safix's own.
`modules/consume/common.nix` declares `secretEntryType`, a submodule of twelve fields — `name`, `key`, `path`, `mode`, `owner`, `group`, `uid`, `gid`, `sopsFile`, `format`, `restartUnits`, `reloadUnits` — and the system scope types `safix.secrets` with it instead of reading another framework's option declaration out of the same evaluation, which was what made that framework's module a required import for an entrypoint whose contract is that it imports nothing.
`path` defaults to `''${safix.installer.symlinkPath}/<name>`, folding the per-entry mint the system module used to perform into the type, so the store root and that default cannot move apart.
`sopsFileHash` is gone, and the ciphertext-edit-causes-a-rebuild behaviour it carried is not: the manifest now carries one `manifestInputHash` over every distinct document it names, emitted under `safix.installer.validate`, which the installer ignores entirely.

The manifest schema is safix's own, versioned, and defined once as `Manifest` in `crates/safix-core/src/install.rs`, refusing an unknown field rather than ignoring it.
`templates`, `placeholderBySecretName`, `gnupgHome` and `sshKeyPaths` are dropped — the first two were emitted empty for schema parity alone, the last two served a gnupg identity safix has never been able to declare — and a `version` field makes a future migration a diagnosis rather than a silent field-drop.

`safix install <manifest> [--check-mode=off|manifest|document] [--ignore-passwd] [--dry-run]` is a new verb, the sixteenth, and the only machine-facing one: an activation runs it, an operator does not.
It also honours `NIXOS_ACTION=dry-activate` as implying `--dry-run`, which performs every step except the atomic symlink swap.

`safix.installer.{package,validationPackage,validate,keepGenerations,useTmpfs,log,environment,agePlugins}` replace every `sops.*` read, and `safix.identity.generateKey` replaces `sops.age.generateKey` at home scope.
The migration is a rename table, in `README.md` under "Migrating from the sops-nix-backed surface"; the new namespace is a superset of what was read, so no configuration becomes inexpressible.
No new line is required of a consumer: each published module name carries safix's own build as a `mkDefault` for `safix.installer.package`, and the build-platform build for `safix.installer.validationPackage`. A tree that imports `modules/consume/nixos.nix` as a plain file path with no flake supplies `pkgs.safix` or names the option, which is what that module's own refusal asks for.

The user scope stops delegating.
`modules/consume/home.nix` builds its own manifest with `userMode = true`, registers `systemd.user.services.safix` on linux and `home.activation.safixInstall` — `entryAfter [ "writeBoundary" ]`, not a bare string — on both platforms, and stops writing `sops.secrets`, `sops.age.keyFile` and `sops.age.sshKeyPaths` into a consumer's tree.
A person's secrets move from `~/.config/sops-nix/secrets/<name>` to `%r/safix/<name>`: `$XDG_RUNTIME_DIR/safix/<name>` on linux and `$(getconf DARWIN_USER_TEMP_DIR)/safix/<name>` on darwin.
That is a runtime directory rather than a home directory, so a user-scope secret no longer survives a reboot without a login, and anything referencing the old path has to move.
A user-mode install mounts no filesystem, chowns nothing, and propagates no restart or reload.

The two published module names per scope are one value.
`homeModules.default` and `homeModules.safix` are the same file, as are `nixosModules.default` and `nixosModules.safix`, with `homeManagerModules` still an alias of `homeModules`; both names stay published, so every existing `imports` line keeps resolving, and every published entrypoint now imports nothing outside its own file.

Templates, `neededForUsers`/`secrets-for-users` relocation and gnupg identities are unsupported, and each is now a refusal rather than an omission: the manifest's `deny_unknown_fields` rejects a `templates` or `neededForUsers` field, and a gnupg-only identity fails evaluation in safix's own words.
safix never supported any of the three; what changes is that the workaround closes — a safix-resolved entry can no longer be reached by another framework's template or relocation, even on a host where that framework is also installed.
A consumer's gnupg configuration also stops suppressing safix's own no-identity refusal, which it previously did on the strength of a configuration safix neither wrote nor could use.

`sopsFileOutsideStoreMessage`'s remedy now names `safix.installer.validate` where it named `sops.validateSopsFiles`; the rest of the sentence is unchanged.

### The clan-core input and the real-clan drill are removed

`clan-core` is no longer a flake input and `safix-bridge-real-clan` is no longer a check.
The input was read by that check and by nothing else, and it was the only path by which a second `nixpkgs` and a `sops-nix` node reached this flake's lock; with it gone, `nix flake metadata` names neither.
Every check that drives the bridge now drives the stub in `crates/safix/tests/support/clan-stub.rs`, and the one thing the retired check established that a stub cannot — that safix's argument vectors mean to clan what safix thinks they mean — is now held by review of clan-cli against the contract the stub's own header cites, which is stated there rather than implied.
`crates/safix/tests/real_clan.rs` is deleted with the check: every test in it was gated on a real clan the tree can no longer put in the environment, so its stated-absence arm would have been permanently vacuous.

### A read verb with a picker, and a nameless `edit`

`safix view [--no-preview] [<user>] [<name>]` is new, dispatched between `get` and `list` — the read paths in operator order — and listed there in `safix -h` too.
Given a name it decrypts that one entry and writes it to the terminal, falling back to standard output where no terminal opens; given none it offers every entry the named user holds for selection, showing the same six columns `safix list` prints, and choosing one proceeds exactly as though that name had been given.
`get` is unchanged: it still writes the value to standard output, with the same exit codes, and is still what a pipeline calls.
Both verbs' help now says which is which.

`safix edit`'s form widens to `edit [--allow-disk-staging] [--no-preview] [<user>] [<name>]`.
With no argument it previously printed a usage line and now opens the same selection, over the entries that user holds excluding every public placement — a public value is not editable, and a refusal reachable by selection is one the choice should never have offered.
That is recorded here under the widened verb rather than as a break: no form that worked before behaves differently.
`edit` now determines the operator's editor before the selection opens, so neither editor variable set is refused before anything is browsed or decrypted.

The preview decrypts the highlighted entry after a quiet period rather than on a keystroke, holds exactly one decrypted value at a time, is drawn in a region the terminal clears on exit so no value enters scrollback, and stages nothing: no plaintext of a previewed value reaches a file.
A rendering is bounded to the region it is drawn in, control bytes are shown as placeholders, truncation is marked, and a value that is not valid text is described by its size.
`--no-preview` on either verb offers the same list and decrypts nothing until a choice is made.

Three new refusal codes: `safix::picker_needs_terminal`, `safix::nothing_to_pick` and `safix::selection_cancelled`.
Each has its own prose, and none reuses the one enrollment raises for a missing terminal.

`safix-core` gains one interface: `Secret::preview_into(&self, sink, lines, columns)`, its third and last egress, shaped as a sink rather than a return so that the plaintext's lifetime is the write's lifetime.
The type's prohibitions on debugging, displaying and serializing a value are unchanged.

No dependency was added for any of this — the matcher, the terminal handling and the draw loop are in-crate over `rustix::termios` — and `deny.toml`, `Cargo.lock` and the supply-chain spec are unedited.
`openspec/changes/add-view-picker/design.md` records why a third-party picker was rejected, and which crate to reach for if the scorer's ranking ever becomes a maintenance burden.

One gap is recorded rather than closed: the verb counts in `README.md` and `examples/README.md` are prose and nothing checks them.
The one count that is machine-checkable is `safix -h`'s own, which the usage scaffold's snapshot holds.

### The three storage roots are the consumer's to name

`flake.safix.storage` is new: a submodule of three `str` options — `encrypted`, `plaintextOutputs` and `generatorRecords` — defaulting to `secrets/safix`, `public/safix` and `state/safix/definitions`, today's spellings.
Additive: an existing consumer who sets nothing resolves every path, every generated rule and every committed byte exactly as before.
Setting one moves that tree; every readable path safix computes — the `sopsFile` of each audience, each public output's `value` leaf, each generator-definition record, each generated `path_regex`, the `.sops.yaml` header's two worked examples, and the catch-all check's tree-shaped probes — is derived from the roots rather than from a literal.
A consumer who wants one parent for all three writes three strings sharing it.

Two refusals come with it, both at evaluation rather than at check time.
A root that is empty, absolute, ends in `/` or carries a `..` component is refused naming the option and the value.
Two roots that are equal, or one nested in another at a `/` component boundary, are refused naming both options and both values; comparison is on component boundaries, so `secrets/safix` and `secrets/safix-public` are accepted while `secrets/safix` and `secrets/safix/pub` are not.
The trees' disjointness was previously an accident of three string literals not overlapping, asserted in four scattered places; it is now an invariant that holds for every configuration.

The resolver also emits `definitionRecord` on every placement rather than only in vault mode, which leaves exactly one implementation of the layout.
`safix-core` no longer constructs a record path: `definition::PREFIX`, `definition::logical_record_path`, `definition::audience_directory`, `public::PREFIX`, `public::LEAF` and `public::is_public_path` are deleted.

### **BREAKING** (vault only): a vault-rooted name now hashes a root-relative readable name

Every opaque file name, public leaf, definition record and in-document key in a declared vault is derived from the readable name *relative to its configured storage root* — `users/alice/secrets.yaml` rather than `secrets/safix/users/alice/secrets.yaml` — so that renaming a storage root moves nothing inside a vault.
Without this, a root rename would re-hash every in-document key, and because sops binds a leaf's ciphertext to its key path as associated data, that is a decrypt-and-re-encrypt rather than a rename — forever, rather than once.

The break is one-time and partial: every ciphertext document, every in-document key and every public leaf changes its opaque name, while a definition record keeps its own, because the `state` hash input was already root-relative.
The relocation machinery cannot move a document from its old opaque name to its new one — it resolves a readable declaration-root path against an opaque vault path, never opaque against opaque — so a vault updated in place shows up in `safix check` as every entry holding no value at its new, still-empty name.
The working order is therefore `safix fix --vault-rollback` before taking this update, then the update, then `safix fix`, which re-adopts the vault under the new names; `crates/safix/tests/vault_migration.rs` holds both the visibility of the break and the fact that nothing relocates itself.
No released consumer is affected: the vault feature is itself unreleased, under `[Unreleased]` above.

### One option for what arrived at system scope

**BREAKING** (nix surface): `config.safix.installed` is gone, with no alias and no hidden retention, so reading it is an evaluation error naming the option rather than a silent empty set.
`config.safix.secrets` is now the whole of what a system configuration reports: typed by the secret provisioner's own entry type — its mode, owner, group, uid and gid coercions, its `sopsFile` default and its `sopsFileHash` default — carrying the path each entry will arrive at, and the exact set safix's installer manifest is built from.
The two options were one set read twice, and the one a consumer was told to read was the one the installer did not use; a consumer reading `config.safix.installed` reads `config.safix.secrets` instead and gets the same attribute set, with the same typing and the same minted paths.
The user scope is unchanged: its `safix.secrets` is still the untyped projection, and `sops.secrets` is still where it lands.
Per entry the system-scope change is additive — every field that was there is still there — with one exception worth naming: an entry that declared no path of its own now carries one, `<safix.installer.symlinkPath>/<name>`, so a consumer relying on a path attribute being absent sees it present.
The old name legitimately survives in one place only, `openspec/changes/archive/`, whose records are accurate history as of their own change.

### A secrets vault, opaque by construction, in a second repository

`flake.safix.vault` is new: `nullOr (submodule { root; namingKey; })`, additive at `null` — the default — so every existing consumer is unaffected until a vault is declared.
Its shape is a naming-keyed submodule rather than the bare path an earlier draft of this option considered: `root` names the second repository every ciphertext document, generated public value and generator definition record moves under, and `namingKey` is a string of at least 64 lowercase hexadecimal characters that keys the hash every vault-rooted name becomes, minted with `openssl rand -hex 32`.
A declared vault's layout is opaque by construction — the ciphertext file, the in-document key, the public-output file and the definition-record path are each a keyed hash of today's readable name — while `.sops.yaml` never moves and stays committed at the declaring flake's own source in every case.

The command-line runtime gains `SAFIX_VAULT_ROOT`, naming the operator's own working tree of the vault, and a cross-root write now commits the vault first and the declaration root second, with a `Safix-Vault:` trailer on the second naming the first's commit; every such commit discloses the lock bump it requires of the declaring flake, naming the exact `nix flake lock --update-input <name>` command when it can determine one.
Six new refusals: `Error::VaultDeclaredWithoutRoot` and `Error::VaultRootWithoutDeclaration` for the two ways the option and `SAFIX_VAULT_ROOT` can disagree, `Error::VaultNotARepository` and `Error::VaultRootNotTopLevel` for a named root that is not a git repository's own top level, `Error::VaultCommitHalfLanded` for the half-landed state a failed second commit leaves, and `Error::VaultRelocationUnreadable` for a migration step that cannot decrypt what it is moving.
Two new `check` findings: `Finding::VaultGitignoreMissing`, for a vault whose `.gitignore` does not cover the disposable creation-rules file `encrypt`/`updatekeys` render there, and `Finding::VaultRelocationPending`, for a readable-layout document, output or record still sitting at the declaration root while a vault is declared.

`safix fix` adopts a vault as part of its ordinary convergence, relocating every pending readable-layout leaf into its opaque vault destination; `safix fix --vault-rollback` runs the same move the other direction while the vault is still declared, and rotating the naming key is the identical migration run again with a new one.

### Fixed

- `safix enroll` no longer reports a refused PIN when the card tool is merely slow to restore its terminal after an answer.
  The wrapper answered a hidden prompt once the terminal had been dark and quiet for a polling interval, and a tool starved of CPU, or one restoring the terminal through a subprocess, keeps it dark past that interval while it consumes the answer; under load that gap was judged a second prompt, and a run that had answered correctly stopped with the one-attempt refusal.
  A prompt is now judged only once the master has nothing queued and the tool has written something since the last answer, which is what a real second prompt always does before it waits.
- The clan and keepassxc lingering reports no longer assert that a removed mapping caused an unclaimed var or entry, or tell the operator to delete it.
  A var or entry with no declared mapping looks the same whether a mapping was removed after it was created or the var or entry was never covered by one, and the declarations cannot tell the two apart, so the report now states both readings without choosing and, for a clan var, names the command that removes it if a person decides it is the former.

### Two-way convergence across the clan boundary, and a placement a shared clan var can declare honestly

**BREAKING**: `flake.safix.bridge.mappings.<id>.clan.machine` becomes `nullOr str`, required when `placement` is `per-machine` (the default, and every mapping declared before this change) and refused when `placement` is `shared`; a mapping that already names a machine needs no edit, and only a newly declared `shared` mapping ever leaves it null.

`placement` (`shared | per-machine`) is new on `clanSide`, honestly expressing the two placements `clan vars get`/`set` can reach — `PerExport` is dropped rather than modelled, because neither of clan's own two contracts can resolve it through any machine, at the clan-core revision this fleet pins.

`direction` gains a third value, `two-way`, folded into `sync clan`'s existing `--direction` filter rather than a fourth verb: `safix sync clan --direction two-way`, or a bare `sync clan`, converges a two-way mapping toward whichever side changed since the last agreement, and refuses to guess when both sides moved, naming the mapping and the two one-way remedies — narrowing a run to `--direction clan-to-safix` or `--direction safix-to-clan` and running once, before the mapping's declared direction reverts to two-way.

Every two-way mapping mints a companion safix entry that records the last agreed value as a digest, sharing the mapped entry's file and audience and distinguished from it by the reserved suffix `-safix-bridge-sync-state`; evaluation refuses a hand-declared entry whose name collides with a companion's, naming the entry, the mapping, and the suffix.

A shared mapping's machine is discovered from clan's own `machines list` rather than declared a second time: the runtime tries each returned machine against `clan vars get`/`set` in turn and stops at the first that resolves, refusing only once every machine has been tried and named none.

A two-way push into clan carries the identical stale-generator refusal and pre-write comparison a `safix-to-clan` write already has, with no override; the two-producers rule that already refused a `clan-to-safix` mapping whose safix side is generator-produced now also refuses a `two-way` one for the identical reason, which is what makes a hand-simulated two-way relationship — two opposed one-way mappings over a generator-produced safix side — refused rather than merely redundant.

`safix-bridge-sync-converge` and the per-outcome `safix-bridge-sync-unchanged`/`-push`/`-pull`/`-conflict`/`-remembered`/`-stale-generator`/`-shared-address` checks hold the convergence over the stubbed clan; `safix-bridge-real-clan` extends its own fixture with a fourth, shared generator and a real second machine that declares none of them, and now covers the four outcome classes, the two-way stale-generator refusal, and the addressing search's skip of a real, unrelated candidate.

### import and export retire into sync's clan target

**BREAKING**: `import` and `export` no longer exist as subcommands, with no alias and no deprecation period.
`sync` gains a `clan` target: `safix sync clan [<mapping>...]` converges every declared bridge mapping, or the ones named, each moving in its own declared direction — `safix-to-clan` and `clan-to-safix` mappings converge in the same run, where reaching both previously took two commands.
A new `--direction clan-to-safix|safix-to-clan` option narrows a `sync clan` run to mappings declared with that value, replacing what running `import` alone or `export` alone used to mean; `pull`/`push` are not offered as spellings, because a direction word whose meaning depends on which tool is speaking is exactly what this bridge already refuses.

`sync` also gains a `keepassxc` target: `safix sync keepassxc [<mapping>...]` is exactly the pre-existing `safix sync [<mapping>...]`, renamed to make room for the clan target beside it.
Bare `safix sync` with no target and no mapping name converges every declared relationship on every target, each in its own declared direction or mode; there is no `all` target, because a second spelling for the same run invites the two to drift.

`audit` gains the same two targets: `safix audit clan [<mapping>...]` is the pre-existing `audit`, renamed; `safix audit keepassxc [<mapping>...]` is new, a read-only comparison of the keepassxc mirror that writes nothing and reports lingering database entries the same way `sync`'s own report already does.
Bare `safix audit` compares every target.

Mapping names become variadic on both verbs, on both targets: `sync`/`audit` accept zero or more names after a target, where each of `import`, `export` and the pre-existing `audit`/`sync` accepted at most one.
A target argument is required before any mapping name, because a mapping id may be declared under both `flake.safix.bridge.mappings` and `flake.safix.keepassxc.mappings` without conflict, and a bare name would be ambiguous exactly when the two collide.
The mapping ids `clan`, `keepassxc` and `all` are refused at evaluation, in both mapping namespaces, so the first word after `sync` or `audit` is always unambiguously a target keyword or a mapping name, never both.

`keygen` gains `--show`: prints the operator's own public recipient, derived from the identity already minted on this machine, and mints nothing; it refuses, naming plain `keygen` as the remedy, when no identity exists yet.

`import` is retired with a recorded reservation rather than a silent removal: the word is reserved for a future, unbuilt feature — ingesting a value from an external plaintext source one entry at a time, analogous to clan's own `import-sops`, plaintext only in memory and never written to a tree — and `safix --help` records the reservation so the absence reads as a decision rather than an oversight.
`export` is retired permanently, with no reservation: the operation clan's own word names, a bulk plaintext dump, is the one safix's design refuses to build on either side of the boundary.

### safix upload seeds a machine's host identity before its first activation

A new `safix upload <machine>` command mirrors clan's own verb of the same name in what it is for — getting material onto a machine before that machine can help itself — and diverges from it in what it moves: clan uploads generated secret values on an ongoing basis, safix uploads only the host identity material a machine needs once, before its first boot, because ongoing secret delivery is already solved by the nix closure and safix's own installer.

Two write modes.
`--directory DIR` writes a pre-seed tree at `DIR` — the operator-supplied private host key at the path a fresh install's `services.openssh.hostKeys` will read it from, plus its public half — touching no network, for `nixos-anywhere --extra-files` or equivalent offline media preparation.
`--to ADDRESS` connects over ssh, probing the target's currently presented ed25519 host key before writing anything, and mirrors clan's own transport shape: root, tar-over-ssh, files at mode `0400` and directories at `0700`, wipe-then-extract at the fixed destination a fresh install's target root is mounted at.

An honest no-op: when the target already presents an ed25519 host key that derives to the machine's declared recipient, remote mode writes nothing and reports that the machine already has what it needs — even with `--force` given — rather than performing a transfer that would either overwrite a live host's own key or silently do nothing while claiming success.
`--identity PATH` supplies the private key material the operator harvested or minted; the command mints no machine identity itself, and refuses when the supplied key's derived recipient does not match the machine's declared one.

**BREAKING** (narrowing, not additive): `safix-cli`'s recorded absence of an upload verb — the help text stating that no such verb exists because activation already delivers what it would — is narrowed rather than removed: `safix --help` now states that no verb exists for *ongoing* secret delivery, and distinguishes this `upload` from clan's own verb of the same name.

### keepassxc's password database may declare a composite key

`flake.safix.keepassxc.yubikey` and `flake.safix.keepassxc.keyFile` declare a YubiKey challenge-response slot, a key file, or both, for a database whose own composite key requires more than a password.
`safix sync` and `safix enroll --store-database` now carry the declared factors alongside the single password prompt those commands already ask for, on every invocation they issue against that database.
Both options default to `null`, so every existing declaration evaluates and runs exactly as it did before this change.
Reading a declared slot to unlock the database is not writing it: safix still issues no command anywhere that creates, reprograms, or deletes a hardware slot.

### The system scope installs its own secrets, into its own store

This is a breaking change to the nix surface for any consumer reading `config.sops.secrets` on a system configuration: that option now reads empty.
`config.safix.secrets` is unchanged and remains the resolved set, and `config.safix.installed` is the same set typed by the provisioner's own entry type, which is what safix's installer manifest is built from.

The system module previously assigned its resolution into `sops.secrets` and inherited the provisioner's activation, whose store, activation-entry name, and identity rule are all hardcoded to being the only installer on the host.
On a machine that already runs another secret store — clan owns `/run/secrets` as a ramfs mount and names its activation entry `setupSecrets`, as the provisioner does — all three collide, and the union of the two failure modes is every activation.
safix now builds its own manifest and runs the provisioner's binary itself, with no patch to sops-nix: the two store roots are manifest fields the provisioner's own builder already overrides for its secrets-for-users submodule.

- The store is `/run/safix.d` and `/run/safix`, movable through `safix.installer.secretsMountPoint` and `safix.installer.symlinkPath`, and an entry declaring no path parks at `/run/safix/<name>`; the root and that default are one claim, because a root moved alone writes into the foreign store instead of colliding with it.
- The installer registers as `system.activationScripts.safixInstallSecrets`, or as `systemd.services.safix-install-secrets` where sysusers or userborn manage users, and the ordering against a foreign store is the consumer's to name: `safix.installer.afterActivation` and `safix.installer.afterUnits`, which on a clan host are `[ "setupSecrets" ]` and `[ "age-decrypt-secrets.service" ]`.
- The system-scope identity is derived by safix — the ed25519 host keys outside safix's own store, with `safix.identity.deriveHostKeys` as the switch — rather than inherited from a provisioner default whose exclusion prefix empties the list on exactly the hosts this change exists for.
- Where nothing is configured or derivable, evaluation refuses naming safix's identity options, because the provisioner's own key-source assertion is conditional on a secrets option safix now leaves empty and would never fire; before decrypting, the installer checks each identity path and refuses naming the ordering options as the remedy.
- Coexistence covers safix's own installer and is demonstrated against the real binary; a consumer writing `sops.secrets` directly on such a host still collides.

The eight `safix-installer-*` checks hold the mechanism, the manifest, the store, the sole installer, the ordering, the identity, the refusals, and the coexistence, and `safix-consumption-system` now holds the inert claim at the system scope's two new surfaces.

### The generator envelope is clan's, and what that costs

This is a breaking change to the generator interface and to what a fragment written for safix 0.2 may assume.
The cost is stated first because it is the change.

0.2 documented, in the `script` option's own description, that "the fragment runs with the caller's filesystem and network".
That sentence is withdrawn.
A generator's script and its validation fragments now run inside a sandbox: the staging root is the only writable path, the nix store is read-only, and there is no network.
A fragment that read a file of the operator's, wrote a note beside its output, curled an endpoint, or reached a tool it did not declare in `runtimeInputs` worked before this change and fails after it, at the read or write itself, with the fragment's own error.

Three consequences are worth naming rather than discovering:

- `runtimeInputs` is now the whole of what a fragment can run.
  The tools are still *prepended* to the caller's `PATH`, but the paths that `PATH` otherwise names — `/usr/bin`, a NixOS profile's symlink tree — do not exist inside the envelope, so a fragment that reached an undeclared tool and worked for whoever wrote it now fails for them too.
- A validation fragment has no writable path at all.
  By the time a candidate is judged the staging root has been shredded, so that fragment gets the envelope's own temporary filesystem and nothing on the host.
  The candidate still arrives on standard input, which is a pipe and crosses the envelope as one.
- Generation refuses where no backend runs, and there is no way to proceed unsandboxed.
  Where clan offers `--no-sandbox`, safix offers nothing: on a machine whose kernel refuses the namespaces bubblewrap is made of, `safix generate` refuses and names what it looked for.

What is bought is the gap `plaintext-staging` states it cannot close on its own.
The staging root was bounded containment, and its documented limit was that a fragment which copied the plaintext it held somewhere else had put it where safix does not look and cannot shred.
That copy now fails.

The envelope is adopted rather than invented — bubblewrap on linux, `sandbox-exec` on darwin, from clan's `clan_lib/sandbox_exec` at the revision this fleet pins — because interop is the point: a fragment meets the same confinement under either system's default executor.
Three deviations from clan's argument vector are recorded in `crates/safix-core/src/sandbox.rs` and in `openspec/changes/adopt-generator-sandbox/design.md`.

The fleet needs no declaration change: no generator declared today reaches the network or writes outside its staging root.

### The audience model grows from a person to a subject

Every declaration written against safix 0.2 is a valid declaration of the extended model, and a tree that declares no machines, no groups and no silos generates the same policy, the same rules and the same files as it did before — byte for byte, which is a check rather than a claim.

What grows is the set of things that can hold a key and appear in an audience: a person, a machine, or a group of subjects.
There is one audience algebra over all three rather than a second grant surface beside the first, because a parallel mechanism would double every rule in it — two audience computations, two policy renderers, two revocation reports.
This is phase A of the program `openspec/changes/extend-custody-subjects/` shapes, and the three phases after it are proposed there and not built: `add-service-subjects`, then `add-organization-custody`, then `add-management-delegation`, in that order because each later cut changes who may act rather than only what an audience can name.

### A service is what a secret is actually for, and the boundary is stated rather than dressed up

Phase B of the same program, `openspec/changes/add-service-subjects/`. Phase A deferred one question to it — whether a service resolves to its machines' keys or carries a minted identity of its own — and the fleet answers it: a service resolves to its machines' recipients and mints nothing.

What a service grant narrows is the declaration and the placement. The audience names the service, so review reads who a secret is for, and the landed file belongs to the service's unix user and group, which the host enforces. What it does not narrow is what decrypts: the host identity remains what opens the file, so the machine is the trust boundary for everything running on it. That sentence is on the option itself rather than left to be inferred, and nothing in the tree calls a service grant an isolation mechanism.

A per-service identity was considered and rejected. It would be a second key the same host must read at activation to place the service's files, so the compromise story would be unchanged, and it would add minting, custody, enrollment into every audience file, and rotation on every service move: ceremony without a boundary.

Every phase-A declaration is unchanged, and a tree that declares no services generates the same policy, the same rules and the same files as before — byte for byte, which is the same check the phase-A records are held to.

### Escrow stops being a warning and becomes a declaration

Phase C of the same program, `openspec/changes/add-organization-custody/`.

safix has always printed the corporate case as a caveat: listing an operator-held identity in a person's `recoveryRecipients` buys recoverability at the price of that operator reading everything that person holds. That sentence is unchanged, and what changes is that it is now something a person declares rather than something an operator assembles out of raw keys.

An organization is declarable — `flake.safix.organizations.<o>` — and carries its recovery custody and nothing else. It has no membership, because a person relates to an organization in exactly one way and groups already express every people-set an audience needs.

The consent lives on the person, structurally. `flake.safix.users.<u>.escrowedTo` names the organization, every file that person's audience covers gains its custody keys at the next re-wrap, and the option's own documentation carries the trade-off in that person's view. The alternative — a `covers` list on the organization — would put the widening of someone's audience in a file they may never review, so nothing an organization declares can widen anyone's audience and the refusal families make the asymmetry structural.

What that buys is rotation in one place, which raw-key escrow never had. The organization rotates a custody key in its own declaration, one `safix fix` re-wraps every consenting person's files, and no person's declaration changes. The keys are therefore expanded at resolution time and never written into anyone's `recoveryRecipients`: the person holds the consent and the organization holds the keys.

Two more reaches come with the principal. A machine's or service's `owner` may name an organization, with `ownerOf` grants resolving to its custody keys, and a grant may name an organization directly as its own audience element, `=<organization>` — the fifth element form, on the marker set the injectivity argument and the property test already read. A group may not contain one: a principal is not a member, and an audience wanting an organization's custody names it.

Withdrawal and a shrunk custody are narrowings, reported as the revocations they are with the not-retroactive disclosure every other narrowing carries. Which half of the report each lands in follows from whose key is left behind: a withdrawn consent leaves the organization's own custody key, so `check` names the organization, and a retired custody key answers to no declaration, so it is reported as the key it is on the files it opened.

An organization whose custody is empty is refused everywhere it is reached — by an `escrowedTo`, by a grant, by an ownership resolution — each evaluation listing every violation at once. Organizations share the one subject name space, with collisions refused. And a declared organization nothing references generates the same policy, the same rules and the same files as a tree without it, byte for byte, which is the same check the phase-A and phase-B records are held to.

The marker question phase A raised is now answered for this program: the alphabet is complete at five element forms, because phase D adds no subject kind.

### Delegation becomes a record, and the verbs learn whose act they are performing

Phase D of the same program, `openspec/changes/add-management-delegation/`, and the last of it by design: delegation without silos and ownership already in place would have been the operator reading everything, which is the configuration safix warns about.

The boundary comes first, because it bounds everything under this heading. Delegation binds the cooperative path and is not authorization. The tree is the authorization: anyone who can commit can edit these declarations by hand, evaluation refuses structure rather than people, and no delegation record places a key in any audience. What the refusals buy is that a scaffold and the identity it is attributed to cannot disagree. This is safix's one refusal family that guards a process rather than a structure, and it says so on both options, in the README, in `safix group -h` and in the refusals themselves — one sentence, defined once in `safix_core::delegation::BOUNDARY` and held there by a test.

Two records, both declarations, neither conferring a read. `flake.safix.organizations.<o>.managers` names the people who scaffold for an organization, and `flake.safix.users.<u>.managedBy` is that person's own consent to being scaffolded for — the shape `escrowedTo` already has, and for the identical reason: nothing an organization declares may subject anyone to it, so a review of one person's record shows everything that binds them. Either side naming what the fleet does not declare is refused at evaluation, listing every violation. A delegation that is declared *and* referenced is still byte-inert, which is the property the change rests on: managing confers scaffolding, never reading, and the committed policy of the repository's own fixture fleet is unchanged by acme naming a manager and bob consenting to it.

The acting identity is the one the commit will carry. `safix enroll` reads `git var GIT_AUTHOR_IDENT` — one resolution of `user.name` and `user.email` through this repository's configuration, its includes and the environment an invocation overrides them in — before it selects a card, and refuses an out-of-scope actor there rather than after a card's PIN and PUK have been replaced. There is no `--as` flag, deliberately: it would let the check and the attribution disagree, which is the whole of what the record is for. The identity is matched to a declared person by name and by nothing else, because no declaration maps a git identity to a person and taking one from an address's local part is how the wrong name ends up in history; a commit identity nobody declares is its own refusal, with its own remedy. A permitted scaffold records the organization in its commit body, so history says what the act was performed as beside who made it.

`safix group add|remove <group> <subject>` is new, and it is the verb the model was missing: membership was a hand edit, and a hand edit is where the disclosures get skipped. It writes through the same declaration editor `enroll` writes through — one inserted or one removed line in `safix/groups/<group>.nix`, parsed by the real parser before anything is staged, the recipient policy regenerated from the declarations that edit implies, and the two committed together. `remove` prints the not-retroactive disclosure every narrowing in safix carries and names `safix check` as the report that will carry the shrink, keeping `fix` where it belongs: the alignment, not the remedy.

Delegation over a group is the silo set that holds it. A set whose groups reach an organization's managed people is that organization's, and every group in it is that organization's managers' to edit — including one holding none of its people, which is what a silo is: two sides of a boundary administered together and held apart. That reuses the one organizational-boundary record the model has instead of inventing a per-group owner field, and a group no silo set names is covered by nobody and stays editable by whoever can commit.

Nothing changes for a fleet that declares neither record. Every verb behaves exactly as it did, an unmanaged target consults nothing and mentions nothing, and the suite asserts that with the sharpest fixture available: an identity the declarations do not name at all scaffolding for an unmanaged person, and proceeding.

What is deliberately absent. Bulk onboarding: a hundred hosts are groups' and tags' problem and solved, while a hundred people arrive one custody record at a time by design, because each brings a key only they should mint. Manager hierarchies, roles and per-verb grants: one flat list per organization, and the first fleet that needs more will know what it needs. And `safix adduser` gained no gate, because it cannot need one — its target is by construction a name the fleet does not declare, so no `managedBy` can exist for it, and a person the declarations already name is refused before delegation could be reached.

### Added

- The check workflow builds `aarch64-linux` on GitHub's arm64 runner, the full surface beside `x86_64-linux`'s: same kernel, same user-namespace step, nothing of its own.
  The binary cache is wired behind its secret: with `CACHIX_AUTH_TOKEN` present the run substitutes from and pushes to `sernl-safix`, and without it the workflow is what it was.
  `v0.2.0` is now a signed, annotated tag with a matching GitHub release, and a repository ruleset refuses updates and deletions of `v*` tags, so a version, once cut, stays where it was cut.
- `flake.safix.organizations.<o>.managers` and `flake.safix.users.<u>.managedBy`: the two halves of a delegation, and `flake.safix.lib.delegation` as the projection the verbs read them through.
  Neither places a key in any audience, so a fleet declaring both derives the byte-identical tree; either side naming what the fleet does not declare is refused at evaluation.
  An organization with no custody may still name managers, because managing is not reading, and an organization naming no managers is not an error — it manages nobody, and the verb that reaches one says so rather than the evaluation refusing a tree whose artifacts are all correct.
- `safix group add|remove <group> <subject>`: one name inserted into or removed from a group's `members` list in `safix/groups/<group>.nix`, parsed before staging, with `.sops.yaml` regenerated from the declarations that edit implies and the two committed together.
  `remove` prints the not-retroactive disclosure and names `safix check` as the report that carries the shrink; `safix fix` stays the alignment rather than the remedy.
  A `members` value the editor cannot read — one computed elsewhere — is refused rather than compounded, on the precedent a list-valued `recoveryRecipients` set already set.
- Five refusals: `actor_undeclared` and `scaffold_out_of_scope` over the delegation, and `unknown_group`, `unknown_subject` and `no_group_declaration` over the group verb.
  The first two are the one refusal family in safix that guards a process rather than a structure, and both carry the sentence that says so.
- Seven checks: `safix-delegation`, `-refusals` and `-unmanaged` over `crates/safix/tests/delegation.rs`, and `safix-group-add`, `-remove`, `-delegation` and `-refusals` over `crates/safix/tests/group.rs`.
  The delegation records and the silo-coverage rule join `safix-subjects`, where the byte-inertness of a declared *and* referenced delegation is held beside the projection that reads it.
- `flake.safix.keepassxc` and `safix sync`: declared safix entries converge with entries in the operator's password database, one mapping at a time, in the mode each mapping declares.
  Four modes, named the way the clan bridge names direction and taken from the vocabulary this fleet's own file-sync declaration already uses for pairs: `safix-to-keepassxc` makes the database follow safix and reports the database-side edit it overwrote; `keepassxc-to-safix` makes safix follow the database; `two-way` converges toward whichever side changed since the last agreement; `backup` writes where the database has none and never overwrites one that differs.
  The mode is declared rather than passed, because a remembered flag on a verb is the drifting operational knowledge a declaration exists to end.
  No mode deletes an entry on either side, under any circumstances. Deletion propagation is the one part of the model deliberately not taken: an accidental deletion of a secret is not a state a sync should be able to reach, so a removed mapping leaves its last database value where it is and the report says nothing declares it.
- A pull is the ordinary write path wearing a different source, which is the seam `settle-clan-vars-parity` and `enroll-hardware-custody` also write through: the database's value reaches `safix_core::set::run_committing` through a `ValueSource` holding it, so the empty-value refusal, the recipient-drift refusal, the staged write, the rename and a commit naming the mapping all happen because it *is* the hand-set path.
  `bridge::held_by_safix` is now addressed by the three names rather than by a clan mapping, so what safix holds for one entry has one reader that the transfer, the audit and the mirror all reach.
- Two-way's memory of the last agreement is a digest held inside the encrypted database and never in the repository, and that is a security decision rather than a filing one: a committed digest of a secret value confirms a guessed value offline for anyone holding the tree.
  It is the password of a reserved companion entry beside the mapped one, at the entry's path plus `.safix-sync-state`, and evaluation refuses a mapping that tries to declare that name — so no admissible declaration can name any companion.
  The design asked for a protected custom attribute on the entry itself, and that was amended during apply for a measured reason recorded in `openspec/changes/add-keepassxc-sync/design.md` under D2: `keepassxc-cli` 2.7.12 has no custom-attribute write on any verb, so the attribute mechanism existed over one transport and not the other, and `Password` is the one protected field both can write.
  The memory is written after the value it is about and only as part of a converging write. The other order loses data — it would record an agreement on a value only one side holds, and the next run would converge the wrong way — and writing it on its own would break the rule that agreement writes nothing anywhere. A two-way mapping whose sides agreed before safix ever ran therefore has no memory, and its first divergence is a conflict rather than a guess.
- One transport rather than two, and this is the change's other apply-time amendment.
  The Secret Service collection KeePassXC publishes *is* its exposed group, so an item found or created through it belongs to whatever group the operator's exposure setting names rather than to the group a mapping declares. Two transports addressing different entries would make a mapping's convergence depend on which one ran, and a service read of an entry in an unexposed group is indistinguishable from the database holding no value — which would let a `backup` mapping write a secret into a group no declaration named, an outcome the report has no way to state.
  So sync reaches the database through `keepassxc-cli` alone, with one password prompt per run. `safix enroll --mirror-to-store` keeps both transports and is not inconsistent with this: its entry is safix's own and addressed by an attribute, for which the exposed group is the right home. Design D7 records both halves.
  Every value travels standard input in and a pipe out, on both paths, and no value reaches an argument vector or an environment variable.
- `flake.safix.keepassxc.database` is a string rather than a nix path, and the reason is not stylistic: a nix path is copied into the store when it is interpolated, so declaring the fleet's 292 MB encrypted database as one would put a world-readable copy of it in the store on every evaluation. There is no default, because there is no database safix could name that would be the right one.
- A value carrying a newline is refused per mapping rather than written or trimmed.
  The store's own command reads an entry's password as one line, so what would land is the bytes before the first newline — a mirror that lies about what it holds. And because the comparison that decides whether a run has anything to do is byte-exact, a value ending in a newline would differ from the stored one on every run and rewrite the whole database each time, forever. The refusal names the actual remedy: re-establish the value with `printf` where `echo` minted it.
- Convergence is load-bearing here rather than an optimisation, because a kdbx save rewrites and re-uploads the whole file.
  Both sides of every mapping are read and compared first, every database write of a run is then issued consecutively with no read between two of them, and the pulls follow — a pull commits in this repository, and a commit between two database writes would be a commit inside the window the burst exists to keep one save wide. A run over mappings that agree writes nothing anywhere.
- Nine refusals, and a report of its own rather than more rows in `check`: `no_store_database`, `unknown_sync_mapping`, `store_locked`, `database_unreadable`, `store_pipe_missing`, `store_command_failed`, `value_spans_lines`, `sync_source_empty` and `store_entry_absent`.
  Each mapping is reported as unchanged, updated, pulled, conflict, refused or not judged; every declared mapping appears whatever happened to it; a mapping whose safix side did not decrypt is reported rather than skipped, for the reason `audit` gives — a report that dropped those would be a report about who ran it. No value and no derivative of a value reaches any output path.
- Twelve checks over the new verb: `safix-keepassxc` and `safix-keepassxc-drill` over the declaration's refusals, `safix-keepassxc-refusals` as the consumer-facing member of `mkChecks`, and nine over the integration suite — `safix-sync`, `-converges`, `-pull`, `-two-way`, `-backup`, `-refusals`, `-unjudgeable`, `-burst`, `-leftovers` — plus `safix-store-cli`.
  That last one is the only check in this repository that drives the real `keepassxc-cli`, against a database it creates with `db-create` inside its own temporary directory; every other one drives a model, which answers the vectors safix sends because it was written to. It found what no model would have: `ls -R -f` over a database holding nothing prints `[empty]` rather than nothing, which the runtime has to skip or a fresh database reads as holding an entry with that name.
  The model is the enrollment change's card stub extended with the verbs sync drives, and its enrollment shape is matched exactly first so that path's checks keep testing what they tested. `refuse_a_real_database` is the structural counterpart of `refuse_a_real_card` and checks both halves — the override has to name the stub and the declared database has to be under the fixture's own scratch directory — because the accident it prevents is editing the fleet's root of trust. The four drills observed red are recorded in `modules/flake/checks/cli.nix`.
- `safix enroll`: one verb from a blank hardware key to a proven recovery identity, with a touch as the ceiling of required interaction.
  It selects the card, provisions PIV access when the card is factory-fresh — a safix-generated PIN, a distinct safix-generated PUK, and a random management key put on the card under the PIN and stored nowhere else — generates an age identity in the first empty retired slot, appends the identity block to the same file `safix keygen` appends to, adds the card's recipient to the person's `recoveryRecipients`, regenerates the policy, re-wraps every governed file, and commits the three together.
  Everything is additive on every path: nothing is removed or replaced, a backup key is the same verb run again, and a re-wrap that dropped a recipient a file had before the run is refused rather than committed.
- The step the manual ceremony never had: the card alone opening a governed file in the person's audience, with an identity source holding only the card's stub.
  age sorts native identities before plugin identities, so an ambient `keys.txt` would satisfy the decrypt with a software key and the proof would be about that key; the isolated source and the cleared identity variables are what make it about the card.
  A proof that has not passed leaves the enrollment reported incomplete and exits non-zero, with nothing undone — the identity, the recipient and the re-wrap are additive and correct on their own.
  `openspec/changes/enroll-hardware-custody/design.md` records the decision under D4, and the gap `dotfiles`' `one-unlock-bootstrap` design named is what it closes.
- No credential safix generates reaches an argument vector or an environment variable, on any path, and that is what the pseudo-terminal wrapper in `safix-core` is for.
  `age-plugin-yubikey --generate` reads its PIN from a terminal and from nowhere else — there is no flag, and its prompt returns the empty string off-tty.
  `ykman piv access` does have credential options, and they are deliberately omitted so that it prompts instead: an argument vector is readable by every process on the machine, which for a PIN is the difference between a credential and a published one.
  What does travel as an option is the serial, and the *current* PIN and PUK of a factory-fresh card — the constants Yubico documents and every card ships with, which grant nothing to whoever reads them and which provisioning only ever meets because the state probe routes an already-provisioned card away.
- The prompt is recognised by shape rather than by text: a password prompt is a program turning the terminal's echo off, and the pseudo-terminal's attributes are readable from the master end, so a tool upgrade that rewords a prompt still gets its answer.
  Every prompt of one invocation is answered with the same value and at most a bounded number of them, which is what makes the drive sound rather than a guess: nothing observable separates one prompt from the next, because a hidden read restores the terminal the instant the answer arrives, and both tools set and restore it with `TCSAFLUSH`, which discards anything written ahead of the prompt it belongs to.
  A retry is spent by submitting a value, not by declining to, so a prompt past the bound is not answered at all — which for `change-management-key --protect` and for the generator, where the prompted value is the one the card judges, means the counter stops one below where it started rather than at zero.
- The generated PIN and PUK become the person's own safix secret by default, named for the serial, written through the same path `safix set` writes through, with `--no-store-pin` as the opt-out.
  The caveat is stated beside the default rather than under it: a PIN readable by the software identity adds protection only once that identity is retired or absent.
  `--mirror-to-store` writes them to the password store as well — the session's secret service when it answers, with no prompt at all, and `keepassxc-cli` with one password prompt when it does not, and skippable entirely.
  Both transports take the credentials on standard input; neither argument vector can carry one.
- `flake.safix.enrollHook`, beside `onboardingHook`, receiving the person, the serial and the card's recipient.
  Registration with clan is not the hook's: when `flake.safix.bridge.clanFlake` is set, the recipient goes through `clan secrets users add` (or `add-key`, reached by outcome rather than by reading clan's wording), which is what keeps safix from writing into clan's store.
  Unset is a supported configuration: enrollment succeeds without it, having done less, and says so.
- Three refusals whose reason is a page rather than a sentence.
  No OTP slot is written under any flag, and asking is refused with the hazard named: a programmed challenge-response slot is what opens a password database, the database has no record of the secret it was built with, and writing that slot ends it permanently for every copy.
  `--touch-policy never` is refused, because a card that decrypts without a touch is a smartcard emulating a file.
  A run with no terminal is refused before the card is touched, because somebody has to touch it and somebody has to be told when.
- Ten checks over the enrollment target, driven against a card surface that records what it was handed: `safix-enroll`, `-provisioned`, `-backup`, `-refusals`, `-one-attempt`, `-one-attempt-ykman`, `-proof`, `-proof-isolation`, `-hook` and `-custody`.
  `ykman`, the age plugin and the two password stores are stubbed for the reason clan is — the claims are about the delegation, and a stub can be asked what it saw — and for one more that clan does not have: the real tools act on hardware, so a suite that drove them would be one argument away from an irreversible loss and one that drove a real password store would write into the operator's own.
  What the checks deliberately do not establish is that an `age1yubikey1…` recipient is one real sops can wrap a data key to, because wrapping to a plugin recipient runs the plugin and the plugin runs the card; the passing path of the proof machinery is asserted separately, against real sops, with a software identity standing where the card's stub goes.
  The six drills observed red while the change was written are recorded in `modules/flake/checks/cli.nix`.

- A third top-level tree, `state/safix/definitions/`, holding one plaintext line per generated value: a digest of the generator declaration that minted it, written by `safix generate` in the same commit as the value and refreshed by every regeneration.
  Neither existing tree could hold it. A path named for secrets has to mean that everything under it is encrypted without qualification, and `public/` means declared public outputs a nix module reads at evaluation; a bookkeeping file there would dilute that into "plaintext things safix wrote".
  The digest covers everything that decides what a mint produces — the script, `runtimeInputs`, the `network` grant, prompts, dependencies, the outputs with their secrecy, and the validation fragment — and neither of the two fields that cannot: `description` is a label and `share` is derived by the resolver from the entries.
  No value and no derivative of a value is in the record, which is what lets it be committed in the clear. It carries a leading format tag, so changing the canonical form reads as unknown-version rather than as universal drift — and that tag is at `safix-definition-v2`, because covering the grant is the first thing to have moved it.
  `safix-core` gains `definition` for the record and computes the digest itself rather than taking a dependency for it; `openspec/changes/settle-clan-vars-parity/design.md` records the two rejected locations, a reserved key inside the sops document and a derivation from git history.
- `safix check` gains a fifth finding class over that record: a generated value whose recorded definition is not the one the declarations carry now.
  It names the entry, the generator, the record, and both remedies — regenerate to adopt the declaration, revert the edit to adopt the value — and recommends neither, because the tree holds two things that disagree and nothing here knows which was meant.
  It carries no value and needs no identity: the question is answered from a digest of a declaration, and `check` still decrypts nothing.
  A value with no record predates the record and is not a finding, which is how everything minted before this change is grandfathered; a record whose format tag this version does not write is not a finding either.
  The producing generator is read off the placements through `Placements::producer_of` rather than off `flake.safix.lib.generatorPlan`, because the plan is guarded — a cycle or two producers for one output throws instead of returning an order — and a report that evaluated it would fall silent on exactly the trees whose declarations are wrong. A test binds the two readings to the one relation `resolve.nix` projects.
  This is what clan reports as `invalid_generators`; measured against the real clan, safix's record is the broader of the two, because clan's `validationHash` is null unless the generator declares `validation`.
- `safix set` reads the value from standard input when standard input is not a terminal, which makes it scriptable — the contract safix's own bridge already relies on when it writes into clan, and a dependency of the planned hardware-custody and KeePassXC work.
  The bytes are stored exactly as sent: `echo` pipes a trailing newline and `printf` does not, and nothing removes one. An empty pipe takes the empty-value refusal, because it is what a failed upstream command leaves behind.
  The terminal path is unchanged. What the piped form drops is the confirmation, and that is the point rather than a concession: the second prompt exists to catch a value mistyped invisibly, and a piped value has no typist.
  The fork is the terminal test on standard input and nothing else, which is `clan vars set`'s own branch, so one piece of calling code scripts both commands.
- `safix-generate-definition-drift` and `safix-value-source`, two more checks over the integration suite.
  The first drives the record and the four states the finding tells apart; the second drives both sides of `set`'s source fork, the piped one over a pipe and the typed one over a pseudoterminal the suite allocates — which is the only way left to reach the prompt path, since a pipe now selects the stream source.
  Four drills were observed red: never reporting drift fails the drift assertion, always reporting it fails the four silences, forcing the prompt path fails the two piped tests, and forcing the stream path fails the terminal one.
  `crates/safix/tests/abort_residue.rs` gains a fifth thing every interrupted run is held to — no definition record for a value it did not commit — and the window where that claim is not vacuous: a mint interrupted while sops holds its candidate open. Writing the record in place instead reddens exactly that test.
- `safix audit`: the report over the clan bridge.
  It compares both sides of every declared mapping, or the one named in either direction, and changes nothing on either side of the boundary.
  A mapping agrees when both sides hold the same bytes and when neither side holds a value yet; it is a finding when the two hold different values, when one side holds a value the other does not, or when the comparison could not be made at all.
  Each finding names the mapping, its two endpoints and the command that converges it, and never a value or a digest of one.
  Its exit codes are `check`'s: zero when every mapping agrees, one when any does not.
- A verb rather than rows in `safix check`, which is a decision about `check`'s contract rather than about the comparison — the comparison is the transfer's own and was already tested.
  `check` decrypts nothing, which is what lets one machine judge files belonging to people whose keys it does not have, and it needs no clan; this needs both, so the verb that needs them carries them and both of `check`'s properties stay unconditionally true.
  A mapping this operator cannot decrypt is reported as one that could not be judged rather than skipped, because a report that dropped those would be a report about who ran it.
  `openspec/changes/clan-bridge/design.md` records the decision under "The audit's shape, and its name", together with the two shapes it was taken over.
- `safix-bridge-audit`, one more single-runtime check, running `crates/safix/tests/audit.rs`.
  Its two drills were observed red: making two present values compare equal fails the diverged-mapping test and the one that transfers between two audits, and skipping the mapping that will not decrypt fails only the test written for it and leaves the rest of the target green.
- `safix generate` refuses a run order carrying a cycle of generators, naming the ones participating in it, before the first generator runs.
  Nothing a consumer's flake evaluates reaches it: `flake.safix.lib.generatorPlan` refuses a cycle at evaluation and leaves the generators inside one out of the order, so an order carrying one came from a stand-in for nix or from a program embedding `safix-core`, for which the plan is a value with public fields rather than that refusal's postcondition.
  Refused before the walk rather than at the generator whose input never arrives, because a run commits as it goes: the alternative mints and commits every generator ahead of the cycle and then reports the first missing input as an empty output.
  `Error::GeneratorCycle` carries the participating generators, so an embedder branches on them rather than on the message.
- `safix-generate-cycle` and `safix-identity-recipiency`, two more checks over one test each.
  The first holds the cycle refusal to when it arrives; the second holds the sentence the consumption module's identity preflight makes about what it did not check — that an identity present and readable and not a recipient of these files does not open them — against fixture ciphertext, which is the one claim on that path an evaluation cannot hold.
  Both drills were observed red, each on the assertion written for it.
- `safix-bridge-real-clan`, the one check that drives the real clan command rather than the stub, over a throwaway clan built inside the check: one machine, three `age`-backed generators, an identity minted per run and a recipient derived from it.
  Every other bridge check drives a stub, which can be asked what it was handed but would go on answering safix's argument vectors after clan changed its command line; this one establishes that those arguments mean to clan what safix thinks they mean.
  It asserts eleven claims through `crates/safix/tests/real_clan.rs`: the raw bytes off a real `clan vars get`, a real `clan vars set` fed on standard input and committing in clan's own repository, a second run of either verb leaving both histories where they were, the two absent-var states told apart by clan's own words, the drift refusal against a real `clan vars check`, `audit` finding a real divergence and finding none once a transfer resolves it, and clan's repository unchanged across every read safix makes.
  Absent rather than trivially green off linux, and its two drills were observed red: withholding the throwaway clan makes all eleven tests report an absence and libtest call them passed, which the result-line guard catches, and putting the stub in the real command's place fails ten of the eleven.
- `network` on the generator submodule, default `false`: the one capability a fragment can be granted, and the only thing the grant does.
  `true` re-shares the network and leaves the filesystem confinement in force, and it governs `script` and `validation` alike, because a validation that verifies a minted token against the API that issued it has the same need its script had.
  It is a declaration rather than an invocation flag so that which generators may reach the network is a question the tree answers at evaluation, with no runtime consulted and no record to keep of who passed what when.
  `safix-generators` reads both answers out of the resolved placement record, which is the audit surface itself.
- `Error::SandboxUnavailable` and `Error::SandboxUnsupported`, raised by an availability probe that runs once before the first fragment: the first names the backend that did not run, the second says the platform has no envelope.
  Once, because availability does not change mid-run and a refusal after generator three has committed is worse than the same refusal before generator one.
  Neither is convertible into an unsandboxed run, and `generate` now refuses any long flag it does not take, so `--no-sandbox` gets the usage line rather than a refusal about a secret nobody declared.
- `safix-generate-envelope` and `safix-generate-no-bypass`, over `crates/safix/tests/sandbox.rs`.
  The first is linux-only and holds the confinement behaviourally: a fragment writing into the repository fails and the run refuses with that fragment's own failure having stored nothing; a fragment with no grant cannot reach a listener the test holds on loopback, and that listener accepts nothing; with the grant the connection reaches it carrying what the fragment sent while the same write into the repository still fails; a withheld backend refuses before the first fragment, which the refusal's code is what establishes.
  Each escape fixture is drilled against an unconfined run of the same fragment, so an absent file is the envelope's doing rather than the fragment's, and the check reads the suite's absence sentence out of the output so a kernel that refuses the namespaces reports that rather than going green.
  The second is every platform's, because no fragment runs for the argument reader to refuse a flag.
- The envelope's other half in `safix-syscall-proof`: a fragment's open of a file in the repository, refused by the kernel and observed from outside the runtime, with an open inside the staging root succeeding in the same trace so the refusal is the envelope's rather than a fragment that never tried.
- `safix-generate-network-drift`, over the coupling between the envelope and the definition record: a generator that gains `network` reads as definition drift with nothing else about it changed.
  Every other field the digest covers changes what a mint does; this one changes what it *may* do, and the ciphertext of a value minted without the grant is indistinguishable from one minted with it. A digest that left the grant out would report nothing over the flip, which is what makes the test a drill on the coverage rather than on the report.
  This is why the format tag moved: covering a new field moves every digest, so every record written before it now reads as unknown-version and produces no finding, which is the grandfathering the tag exists for rather than a concession made for this change.
- `clan-core` as a flake input, read by that check and by nothing else.
  clan-cli is not packaged in nixpkgs, so there is no attribute to reach for, and the input also supplies `packages.clan-core-flake` — a clan-core whose lock names store paths rather than URLs — which is what lets the throwaway clan lock in a sandbox with no network.
  Pinned to a revision rather than a branch, because the subject of the check is a specific clan's behaviour and an input that moved on every `nix flake update` would redden it for reasons unrelated to safix.
- `flake.safix.machines.<m>`: a machine as a subject, with the age form of the host identity its system scope already decrypts with, the person who owns it, and its tags.
  The recipient is `ssh-to-age` of the host's ed25519 key — the derivation clan uses for its own machine recipients, and the key sops-nix's NixOS module already defaults to — so declaring a machine mints no identity and adds no enrollment step.
  A machine holds nothing of its own: there is no `carries`, no `private` and no `sharedWith` on one, and everything it holds arrives through a grant aimed at it.
  The hardware-recipient refusal `safix adduser` applies to a person does not transfer to a machine, and the reason is the sentence that refusal rests on: a card needs a PIN and a touch once per file while an activation decrypts non-interactively, and a host identity decrypts non-interactively by nature.
- `flake.safix.services.<s>`: a service as a subject, with the machines it runs on, the person who owns it, and the unix user and group its landed entries belong to.
  Its recipients are its machines', so a service introduces no identity and no enrollment step, and its audience file is named for the service, `secrets/safix/shared/%<service>/`, which is what makes a machine joining the set a re-wrap of one file rather than a migration to another. A machine leaving is reported by `safix check` as the revocation it is.
  The unix fields live on the service once rather than on each grant, because they are properties of what the service is on its machines. A per-grant override was considered and left out: every axis added to a grant is an axis the refusals and the revocation report have to speak about.
  Four refusals: a service naming a machine no declaration covers, a grant to a service whose machine set is empty, a name a person, machine or group already holds, and ownership declared toward a machine served by a user-scope profile.
- A service-granted entry resolves at each of the service's machines under the composed name `<service>/<name>`.
  The provisioner's own default path is a function of the name, so the composed one *is* the service prefix with nothing authored, two services granted one name coexist rather than one silently replacing the other, and the only remaining way onto one literal path is a declared `path`, which the existing collision refusal already owns.
  The composed name is safe where a declared name carrying `/` is refused, and the argument is written where the name is composed: both halves are drawn from the alphabet a name is drawn from, so neither can be `..` and the file lands one level inside the directory the provisioner manages rather than walking out of it.
- `flake.safix.groups.<g>`: a set of subjects — people, machines, services, or other groups — whose recipients are its expanded membership's.
  A group audience's file is named for the group rather than for its members, `secrets/safix/shared/@<group>/`, and that is what makes a membership change a re-wrap of one file instead of a migration to another: a hundred-member guest list in a directory name is not a name, and a directory that moves when the list changes is a migration `safix fix` cannot be the remedy for.
  Ad-hoc person-to-person sharing keeps the guest-list form unchanged; the two answer different questions and both stay derived.
  A cycle among group definitions is refused at evaluation with the participants named.
- `flake.safix.silos.<s>`: named sets of groups that no one file's audience may span, refused where audiences are computed rather than where a file is read.
  A silo enforced at read time is a policy hoping nobody misconfigured a file; enforced here it is a file that cannot exist, and the refusal names the file, the subjects and the declaration that forbids it.
  Sets rather than pairs is what keeps the constraint linear, and a group named by two sets is itself refused.
  Deliberately not transitive over ownership: one person may own machines in two silos, because the operator administering both sides is the normal case, and what is refused is a single file readable from both.
- `sharedWith` may name any subject, and `sharedWith."ownerOf.<machine>"` may name the owner of one.
  An `ownerOf` grant resolves through the machine's `owner` record and its audience directory names the reference rather than the person, so a change of owner re-wraps that one file toward the new owner instead of leaving the grant pointed at whoever held the host when it was written.
  Ownership confers nothing else in this phase. An owner does not thereby read the machine's entries or manage its users, because a record that silently granted either would be the escrowed custody safix already warns about, arrived at by accident rather than declared.
- `safix.machine` on both consumption modules, naming the `flake.safix.machines` entry a profile serves instead of a person.
  It is in the shared options rather than the system scope's because selection is custody and custody has no scope: a machine resolves the same set wherever it is consumed, and the standalone home-manager shape is not a second-class consumer of it.
  A machine needs no hostname — it is the host, and has no per-host layer to select through — and its declared tags default `safix.tags`, which is what makes a hundred hosts declarable as tags on machines rather than as a hundred `perHost` blocks.
  `safix.user` defaults to null where a machine is named, so the two are alternatives rather than a pair to unset, and defining both is refused.
- `safix-subjects` and `safix-portability`, two checks over the model.
  The first holds every subject-model refusal on the message it produces and on the resolution throwing, and every resolution on the file and the recipients it derives; the recipient lists are what make a growth, a shrink and a change of owner observable as re-wraps of one file rather than as migrations.
  The second holds design decision D6: every one of those refusals and resolutions runs over a NixOS system, a home-manager profile inside NixOS and a standalone home-manager profile, and a divergence between the three is a red check.
  Its answers are compared to each other and to the literal they agree on, because agreement alone would be satisfied by three shapes resolving nothing.
- `safix-audience-narrowed`, `safix-audience-widened` and `safix-audience-orphan`, over `crates/safix/tests/subjects.rs`: the narrowing reported as a revocation, the widening converged by a real `sops updatekeys`, and a key on the file answering to no declared subject reported apart from the subjects that did match.
  A fourth case joins them in the same suite: a machine leaving a service, reported through the service the audience names and the machine whose key is on the file.
- The service element in `safix-subjects` and `safix-portability`, and one granted service in the fixture fleet the exported checks are instantiated over.
  `safix-portability` reads the landed path off each of the three shapes rather than off safix, because the claim is what the provisioner does with the composed name it is handed, and it holds the ownership asymmetry as the pair it is: the system scope carries the service's account and group, and both home shapes refuse rather than dropping the claim.

### Changed

- `README.md` opens by stating who the project is for: its operator's own fleet and use case.
  The status section's subcommand count now includes the bridge pair and `audit`, the stale no-remote sentence is gone, and the port history is condensed to what the changelog and the openspec records do not already hold.
- Piping a value into `safix set` is no longer the prompt path reading two lines from a pipe.
  A caller that wrote the value twice into standard input now stores both lines and the newline between them, because that is exactly what it sent. The scripted form is one value: `printf '%s' "$TOKEN" | safix set alice grafana-token`.
  This is the one consumer-visible behaviour change in this release, and it is the deliberate half of the feature rather than a side effect of it.
- The catch-all policy check's probes gain the definition-record tree's two shapes, beside the public store's, so a generated creation rule that reached either fails a check rather than encrypting a plaintext record the next time anyone ran sops against that path.
- The recorded absences stand, re-examined rather than restated. No `upload`, because activation already delivers what it would; no plaintext dump and restore, because such a tree outlives the migration that justified it and the backend count is still one.
  Both were re-examined against the custody-subjects extension directed on the same day: machines and services joining the audience model changes who may be in an audience, not how a value reaches a machine.
  The absence of clan's flake-level per-export generator placement is not recorded as a non-goal either, because that question dissolves into that extension rather than standing as an absence.
- `safix check`'s recipient finding names whose custody the keys outside a file's declared audience are, and says what a re-wrap of them is not.
  A member leaving a group, a grant being dropped and a machine changing hands are one state by the time a report reads them — an evaluation records the audience that is and never the audience that was — so the finding that already reported that state is the one extended rather than three new ones added.
  It names declared subjects rather than printing age keys, because an operator reading a public key has to go and look up whose it is, which is the moment a revocation is misjudged; it keeps `safix fix` as the alignment step it is; and it offers a new value per name the file holds as the only thing that revokes.
- The resolver's entry points take the records as one closed attrset with the four subject records defaulted to empty, rather than as two curried arguments.
  A call that names no subjects is the tree that declares none, which is what makes the inertness property structural rather than a claim about a code path. A consumer calling `flake.safix.lib.*` is unaffected; a consumer importing `modules/flake/safix/resolve.nix` directly is not, and that surface was never one safix documented.
- A machine's recipient earns a policy anchor when a rule needs its key and not before, where a person's recipient earns one whether or not any rule names them.
  A person's recipient is their custody record and `safix adduser` writes one before they hold anything; a machine's is a key some rule needs. That asymmetry is what leaves a declared-but-unreferenced machine's policy byte-identical.
- People, machines, services and groups share one name space, and two declarations of one name are refused rather than resolved by precedence: an audience element, a directory and an anchor are each derived from the name alone, so a precedence rule would decide who reads a file silently, at the point one of the two declarations was written.
- The audience alphabet gains a fourth marked element form, `%<service>` beside `@<group>` and `@~<machine>`, and the injectivity argument is stated over the marker set rather than over the pair it was first written for: every marker is outside the name alphabet, and wherever one marker extends another the remainder is outside it too.
  The property test in `crates/safix-core/src/model.rs` builds its element strategy by mapping the marker constant, so a fifth subject kind is covered the day the constant grows rather than the day someone remembers the strategy.
- Sample and fixture people are the names the cryptographic literature already uses: `alice`, `bob`, `carol` and `dave` in place of `ana`, `bo`, `cy`, `carl`, `tama` and `dee`, and `example.com` in place of `example.invalid`.
  `zed` keeps its name, because the roster is what it is outside of and no convention names that role.
  The rename reaches the fixture fleet the exported checks are instantiated over, the generated `modules/flake/checks/fixture-policy.yaml`, the reporter's snapshots, the option examples and the README alike, and the derived artifacts were regenerated by their own generators rather than edited.
  Nothing a consumer declares changes: no option, no path safix derives, and no name it computes from a declaration.
- The `check` workflow builds the surface on a runner that can run it, and reports every failure rather than the first.
  Every push had failed it, for one reason per platform, and neither reason was in the log the workflow produced.
  On ubuntu the failure is the envelope: Ubuntu 24.04 denies a user namespace to an unconfined process without `CAP_SYS_ADMIN`, which is what a nix builder is, and bubblewrap is made of user namespaces, so no generator ran and the runtime said so.
  The workflow clears `kernel.apparmor_restrict_unprivileged_userns` before any build — the machine made able to run the envelope, rather than the checks narrowed to what a stock runner allows.
  nix's own sandbox was never the obstacle: it pivot_roots rather than chroots, so the kernel's `current_chrooted` guard does not fire and the nesting works wherever that restriction is absent, which is what the envelope check's header already recorded about this fleet.
  `nix flake check` gave way to nix-fast-build for the reason the failures were invisible: it stops at the first failing derivation and then names the other ninety-seven as failed without having built them, so one red run reported one check out of ninety-eight.
  A second job evaluates the flake's module system once per declared system, forces the attribute set each one produces down to every derivation's name, and runs both formatters — which answers in half a minute what a build answers in fifteen.
  It is not a check of the checks and does not claim to be: a `runCommand`'s name is a literal and its inputs stay unevaluated, so what it establishes is that all three systems still produce the surface they are supposed to, which is the failure aarch64-linux would otherwise report to nobody.
  It does not instantiate, and the reason is the tree rather than a preference: `safix-module-collision` imports a module out of a store path `builtins.path` produced and `safix-generators` reads a fixture out of a derivation, so `nix flake check --no-build` computes those paths and then refuses the paths it computed — on the runner's own system, not only on another's.
  Instantiation belongs to the build job, whose evaluator realises what an evaluation demands, and the limit is recorded on the job rather than left to be rediscovered.
  nix is given the job's own token for the six `github:` inputs it fetches, because `api.github.com` rate-limits an unauthenticated caller by source address and runs were dying on HTTP 429 before evaluating a single check.
  The x86_64-linux leg builds the whole surface. The aarch64-darwin leg builds what a rented runner can execute, and the difference is the runner rather than the platform: a generator fragment runs inside `/usr/bin/sandbox-exec` there, and on a GitHub macOS runner applying a profile fails with `sandbox_apply: Operation not permitted`, so the generator exits 71 and nothing is written.
  nix's own sandbox is not the obstacle — it is already off on that runner — so unlike ubuntu's user-namespace restriction there is no setting left to relax. Four generator tests of `abort_residue` fail on it, `safix-integration` runs every target in one derivation and fails with them, and every check that runs one of its tests fails for want of a suite to run.
  The workflow excludes that family on darwin and nothing else, deriving it rather than listing it: it asks the store which check derivations reach the suite's and removes exactly those, so a mode added to the suite joins the family the day it is written.
  Nothing is narrowed in the flake, because nothing about darwin is at fault — a Mac that can apply a sandbox profile still gets every check under `nix flake check`, which is what the exclusion says and where it says it.

  It also shows the darwin backend probe to be weaker than the linux one. `Envelope::probe` runs bubblewrap over the real envelope on linux and asks only whether `/usr/bin/sandbox-exec` exists on darwin, so where the file is present and unusable the probe answers yes and the refusal arrives at the first fragment instead of before any of them.

### The darwin staging contract is tested rather than assumed

`staging::memory_backed` asks `statfs` for tmpfs or ramfs, both linux magic numbers, and gains no darwin answer: a RAM disk `hdiutil` attaches carries an ordinary apfs filesystem and `statfs` returns what a disk returns, so any yes would be a guess about a mount the function cannot see the backing of.
So on darwin nothing is memory-backed, `Staging::establish` refuses, and the refusal names `--allow-disk-staging`. That was already the contract; what changes is that it is now asserted, and that the platform is tested under it.

`establishment_answers_the_mounts_it_found` states the contract as one proposition over both outcomes rather than as a linux test and a darwin test, because either half alone is vacuous on the other platform: where a candidate answers memory-backed a root is established, and where none does the run is refused naming the acknowledgement.
It is the test a fabricated darwin yes would have to get past, and it replaces three staging tests that returned quietly when establishment refused and a fourth that asserted outside its own closure — which is why darwin reported "the deliberate panic did not happen" while asserting nothing.

The integration suite runs there under the acknowledgement the runtime documents, threaded into the three verbs that stage — `edit`, `generate` and `enroll`, which are the three places `Staging::establish` is reached from — when `SAFIX_TEST_DISK_STAGING` is set, which is darwin only.
That is not a way around the rule: withholding it would not test the refusal, which is asserted in its own right, it would only stop darwin being tested at all. Nothing changes on linux, and the drill that needs a run without the flag keeps one.

What stays linux-only is the tmpfs guarantee itself. `safix-memory-backing` holds the probe against `/proc/mounts`, and the comparison means something only with both directions present — a probe stuck at either answer agrees with a machine that has only mounts of that kind.
darwin cannot supply the memory-backed direction, so the check would assert the disk-backed half alone and pass a probe stuck at "disk-backed", which is the exact defeat it exists to catch. It is absent there rather than half-made, which is the same shape as `safix-syscall-proof`'s ptrace and `safix-generate-envelope`'s bubblewrap.

### Fixed

- The darwin envelope probe now applies a minimal profile instead of checking that `/usr/bin/sandbox-exec` exists.
  A rented macOS runner ships the binary and still refuses `sandbox_apply`, so an existence answer moved the refusal from before the first fragment to inside it; the probe now asks the machine the same question the linux probe asks — by running the real thing — and the no-backend refusal arrives where the design put it.
- `safix-consumption-ordering` asserted on every platform that sops-nix's provisioner sorts after home-manager's `reloadSystemd` activation entry.
  That entry comes from home-manager's `systemd.user` module and exists on linux alone: the DAG the check reads on aarch64-darwin is `checkFilesChanged checkLinkTargets writeBoundary installPackages linkGeneration onFilesChange setupLaunchAgents`, read off the pinned home-manager rather than assumed.
  `before` answers false for a name it cannot find, so on darwin the check was asserting a step's absence as a wrong order, and failing for it — the first failure of `nix flake check` on that platform, ahead of everything else the run would have established.
  The claim is now present where the step is, every other claim the check makes still holds on both platforms, and the linux side is byte-identical.
  darwin's analogue is `setupLaunchAgents`, and the claim is not moved onto it, because where the provisioner sorts against that one has not been established and a guessed ordering is not a claim.
- `safix enroll` wrote `recoveryRecipients` as a list of bare strings, which the option types as an attrset of anchors, so a real enrollment produced a declaration the next evaluation refused.
  The writer now emits the option's own shape — `"yubikey-<serial>".key = "<recipient>";` — created whole when the set is absent and inserted as one anchor line when it exists, with a list-valued declaration refused rather than compounded.
  What let it slip was the loop never closing: the test asserted the written string and the test stub parsed the same wrong shape, so the fixture fleet now carries the dotted anchor form against the real option, and the stub reads only that form.
- The design record's account of what invalidates a clan generator's recorded validation, corrected against the real clan.
  `validationHash` is null unless the generator declares `validation`, and a null-in-nix, null-on-disk pair counts as valid, so a change to a generator's `script` alone does not make clan call it stale — only a change to its declared `validation` does.
  A generator that declares `validation` and has never run *is* reported stale, so `safix export` refuses the first export into one, which is correct and was not a state any stub fixture would have produced.
  No runtime behaviour changed; what changed is that the claim is now asserted by a check rather than recorded from a reading.
  `openspec/changes/clan-bridge/design.md` holds both findings under "Landing the real clan as a check".

### audit clan reports clan vars no declared mapping accounts for

`safix audit clan` gains a lingering report, in the same shape and under the same name as `audit keepassxc`'s own: clan vars, named `"<machine> <generator>/<file>"`, that no currently declared mapping's clan side accounts for.
It is reported as information alongside the existing per-mapping findings, scoped to the machines the selected mappings currently name or resolve — a per-machine mapping's declared machine, or a shared mapping's addressing machine — never to a clan machine no declared mapping reaches, and it never changes `audit`'s exit status.
`Clan` gains a fourth contract, `Clan::list`, invoking `clan vars list <machine>`; nothing here deletes, on either side of the boundary, and nothing new decrypts a secret var to build this list.
A new `Error::ClanMachineListFailed` stops the whole run when one machine cannot be listed, before any mapping is compared, for the reason an unreachable clan already does.

## [0.2.0] — 2026-08-16

`Cargo.toml` still reads `0.1.0`.
Cutting the version is a release decision and is not made by this section.

### The generator contract is clan's, and what that costs

This is a breaking change to the nix option surface, to the generator interface, and to safix's most load-bearing promise.
The cost is stated first because it is the change, not a side effect of it.

safix 0.1 required that a generated value "travels a pipe and never argv, the environment, or a file", and that values "move through pipes only".
The interoperable generator contract is a filesystem contract: `$out/<name>`, `$in/<generator>/<file>` and `$prompts/<key>` are paths, and an editor edits a file.
There is no version of clan compatibility that keeps the pipe.
Emulating one with FIFOs was considered and refused: a FIFO is not seekable and not re-readable, so `head -c 32 "$in/dep/key"` and any tool that opens its input twice would break with a truncated secret as the failure mode, and a directory of FIFOs cannot answer `ls "$out"` or `[ -f "$out/x" ]`, which scripts written against this contract legitimately do.

So the absolute is replaced by a bounded containment, and the two are not equivalent:

| | pipe (0.1) | tmpfs staging (0.2) |
|---|---|---|
| plaintext at rest on a block device | never | never, unless `--allow-disk-staging` is passed |
| plaintext in memory | for the transfer | for the run |
| plaintext in swap | possible | possible |
| reachable by another process of the same user | no | yes, for the run's duration |
| reachable by root | yes | yes |
| survives a crash | no | no, if the sweep runs; yes, in the window before it |

The fourth row is the one that is genuinely worse.
A pipe between two processes safix spawned is reachable by neither a third process nor a shell; a mode-`0700` directory on `/dev/shm` is reachable by anything running as that user, which on a workstation includes the operator's own shell, editor and agent processes.

What is retained: the pipe requirement is modified rather than deleted.
`set` from standard input, `get` to standard output and every sops invocation still travel pipes end to end, and no value reaches an argument vector or an environment variable on any leg.
`crates/safix/tests/syscall_proof.rs` holds that at the system call, admitting exactly two destinations — a pipe, and a file inside the run's staging root — and sweeping every staging root afterwards, so admitting the second is not a weakening of the reading.

### Added

- `plaintext-staging`: a mode-`0700` directory on a filesystem verified with `statfs` rather than inferred from its name, one per run, every file `0600`, registered for removal before it is created and swept on return, on error, on panic and from both signal handlers.
  There is no fallback to `/tmp` — this fleet's is ext4, so a silent fallback would be the exact failure the rule prevents under a code path that looks like it succeeded.
  `--allow-disk-staging` accepts a disk-backed directory; `SAFIX_STAGING_DIR` names the mount to use, replacing the conventional candidates rather than preceding them, and is verified like any other.
  Replacing is deliberate twice over: an operator who sets it has said where plaintext goes, and a runtime that tried it and quietly staged elsewhere would look like it honoured the setting; and with a fallback behind it no drill on a host that has a tmpfs could ever reach the refusal, so the rule would be asserted only by reading the code.
  Two residual exposures are documented rather than smoothed over: a page swapped before the overwrite is not reached, and the directory is readable by every process running as its owner for the run's duration.
- `files.<name>.secret = false`: a public output, stored in the clear at `public/safix/users/<user>/<name>/value` or `public/safix/shared/<audience>/<name>/value`, given no creation rule, and readable at evaluation through `flake.safix.lib.publicValue`.
  `flake.safix.lib.outputPath` answers for every output and is a path, never a value.
  The store sits under a top-level prefix rather than inside `secrets/`, because a path named for secrets has to mean everything under it is encrypted without qualification.
  The default is `secret = true` rather than clan's `false`: a mistyped field that leaves a value encrypted is recoverable by fixing the typo, and one that publishes a value is not.
- `safix edit <name>`: the operator's own editor on one value, `$VISUAL` then `$EDITOR`, refusing when neither is set and adding no fallback program.
  A non-zero exit writes nothing, an unchanged buffer commits nothing, an emptied buffer takes the existing empty-value refusal, and a changed buffer goes through the same write path `set` uses.
  A verb rather than an option on `set`, because the two have different custody profiles and an option would make custody a function of a flag.
- `share` on a generator: derived from its outputs rather than authored, true exactly when every entry it writes is `shared`, and refused when the outputs disagree.
  That constrains a generator's outputs to one audience, so one file, so one rename — which closes the crash window a keypair's two renames used to open.
  It does not close in general: a `--regenerate` cascade still commits per generator.
- `checks.safix-public-no-rule`, matching every generated creation rule against every public path.
  The public store's shape also joins `catchAllProbes`, so a rule reaching it fails two checks that ask different questions.
- `flake.safix.bridge`: the declared relationship between a clan var and a safix entry.
  One `clanFlake` per consumer, and `mappings.<id>` naming a clan machine, generator and file, a safix user and name, and a direction.
  Direction is written as its endpoints — `clan-to-safix` or `safix-to-clan` — rather than as `import` or `export`, because `clan vars export` moves values out of clan and `safix export` moves them in, so a direction spelled with either word means opposite things depending on which tool the reader has in mind.
  Evaluation refuses five mistakes that are local to the consumer and claims nothing about the clan half, which lives in another flake.
- `safix import` and `safix export`, one per direction, acting on every mapping of theirs or on the one named.
  Each mapping is reported as unchanged, updated, absent at source, or refused with its reason; a refused mapping does not stop the others and the run exits non-zero.
  An imported value is written by the same path a hand-supplied value takes, so it acquires the recipient-drift refusal, the staged write and rename, and a commit naming the mapping and the direction.
  An exported value is written by `clan vars set` with the value on standard input, and clan commits it in clan's own repository.
- Both verbs read both sides before writing either, and an agreeing mapping is not written and not committed.
  For export the comparison is load-bearing rather than an optimisation: clan's write is unconditional and its `age` backend re-encrypts an unchanged value into fresh ciphertext, so without it every run would commit in the clan repository for every mapping, forever, each diff decrypting to what it decrypted to before.
- Refusal codes `safix::mapping_wrong_direction`, `safix::source_has_no_value`, `safix::source_unreadable` and `safix::generator_definition_drifted`, alongside `safix::clan_unavailable`, `safix::clan_pipe_missing`, `safix::clan_var_unknown`, `safix::clan_command_failed`, `safix::unknown_mapping` and `safix::no_clan_flake`.
- Refusal codes `safix::staging_not_memory_backed`, `safix::staging_unusable`, `safix::generator_output_missing`, `safix::no_editor`, `safix::public_not_editable` and `safix::editor_failed`.

### Changed — breaking

- A generator script writes `$out/<name>` per declared output instead of printing its value.
  Standard output is no longer a value; it reaches the operator like standard error.
- A prompt is the file `$prompts/<name>`, and `$prompts` is created only when prompts are declared — clan's behaviour, matched so no script comes to rely on the difference.
  Unlike clan, an ambient `$prompts` is removed from the environment rather than inherited.
- A dependency is the file `$in/<generator>/<name>`, keyed by the entry the producing generator is declared on.
  A dependency nothing generates — a hand-set value, which safix has and clan does not — is keyed by its own name.
  Only declared dependencies are placed under `$in`, where clan places every file of the dependency generator: safix's edge names an entry, and materializing its siblings would hand a script plaintext it never declared.
- Output bytes are stored exactly as written.
  0.1 stripped one trailing newline from a single-output value; under this contract the file *is* the value, and removing a byte would corrupt every key whose last byte is a newline.
  A generator that wants no trailing newline writes with `printf`.
- `generator.files` is an attribute set carrying `secret` rather than a list of names.
- The JSON multi-output form is gone: several outputs are several files, so `safix::generator_not_an_object` and `safix::generator_keys_differ` are retired and replaced by `safix::generator_output_missing`, which names the absent output and lists what `$out` did contain.
- The `$in_<name>` descriptor interface is removed with no compatibility mode, and evaluation refuses three shapes by name: a script referencing `$in_`, a script referencing `$out_name` where it names nothing, and a script that never references `$out`.
  Each names this change and gives the rewrite.
  A compatibility mode was refused because the two interfaces differ in custody rather than in spelling: a run containing both would stage plaintext on a filesystem while the per-generator documentation claimed a descriptor-only guarantee.
- The hyphen-to-underscore identifier mapping and the input-collision refusal that rested on it are gone.
  Prompts and dependencies no longer share a name space, because one lives under `$prompts` and the other under `$in`.
- `safix::dependency_has_no_value` names the dependency and the path it would have been written to.
- A public output is not selected for the secret provisioner.
  It has no ciphertext, no key and no creation rule, so an entry for one would be an activation that fails to extract a key which will never exist.
  It stays in `flake.safix.lib.placements`, where `generate`, `list` and `check` read it.

### Fixed

- A signal arriving while a generator's script or its validation fragment is running now ends the run with 130 or 143 rather than reporting the generator as having failed.
  A script the operator interrupted is a child that died on a signal, so what `wait` reports carries no exit code; read as an ordinary result that is a failure, and the run ended with 1 and a sentence blaming the script for the operator's Ctrl-C.
  The validation case was worse: it said the candidate had been judged and rejected when nothing judged it.
  Both readings are now taken before the status is interpreted, and the child's own termination signal is read alongside the handler's flag — a keyboard interrupt reaches the whole process group, so the child dies at the same instant the runtime is signalled and the flag may not be set yet.
  Only `SIGINT` and `SIGTERM` are read that way; a child killed by `SIGSEGV` failed.
- The quiescence lock now covers the generator's script and its validation, as it already covered sops.
  Without it the signal handler's sweep could remove the staging root while the script was still writing into it.

### Not adopted

- clan's `validationHash`, as a thing safix computes, records or writes.
  It answers "has the definition changed such that this value is stale"; safix's `validation` answers "is this candidate acceptable before it is written".
  Neither subsumes the other, and safix writes into git, so the failure to prevent is a bad value reaching a committed file rather than a stale one persisting.
  `validation` is unchanged: the candidate arrives on standard input and `$out_name` names the output under judgement.
  What safix does do with clan's is *ask about it*: `safix export` refuses a mapping whose clan-side generator clan already considers stale, and it establishes that by running `clan vars check --generator` rather than by reading the hash clan recorded, which is a file in clan's store.
  Nothing in the runtime writes that record.
  See "The bridge" below for why the refusal exists at all.
- clan's generator sandbox.
  clan runs a script inside `sandbox_cmd` with the staging root as the only writable path and refuses when sandboxing is unavailable.
  Adopting it is a second material change to what a generator may do, would break a generator that reaches the network, and is separable from the interface change.
  Whether it becomes its own 0.2 change or is deliberately out of scope is an open question for the operator.

### The bridge, and the two decisions it turned on

The operator's requirement was bidirectional and explicit: values move from clan into safix and from safix into clan, top to bottom and bottom to top.
Two questions gated it, and both are answered here rather than left to be inferred from the code.

*clan is reached only through clan's own command, in both directions.*
The brief specified that import decrypt clan material with the operator's admin identity, and that is not what shipped.
This fleet's clan sets `secretStore = "age"`, so "decrypt clan material" would have meant implementing clan's age backend — its directory scheme, its recipient sidecars, its stanza type — inside safix: a second decryption path for a store safix does not own, whose layout is versioned by someone else, and which would silently support that one backend and no other.
Symmetric delegation costs one thing, which is that a consumer without clan-cli cannot import either, and that is arguably correct because a consumer with no clan has nothing to import from.
The runtime reads, writes, encrypts, decrypts and parses none of clan's stored files, and `safix-bridge-transfer` drives a clan that records what it was handed rather than asserting this from the shape of the code.

*An export into a generator clan already considers stale is refused, not written.*
clan records a validation per generator and regenerates when the recorded one no longer matches the definition.
`clan vars set` does not update that record, so changing a clan-side generator's definition and then running a routine `clan vars generate` silently replaces whatever was exported.
The hazard is that it is triggered by editing a nix file rather than by running a command, and that `clan vars get` keeps returning the old value in the meantime — both confirmed against a real clan rather than inferred.
So `safix export` asks clan whether the generator is stale and refuses when it is, naming both remedies: bring clan's side back into agreement, or declare the mapping `clan-to-safix` instead, which is the right shape when clan's generator is the producer.
There is no flag that exports anyway, because safix has nowhere to record that a var is externally supplied and a flag would turn a refusal into a silent loss.

One requirement was deleted rather than implemented.
The bridge surface once required evaluation to refuse a `safix-to-clan` mapping whose source entry had "neither a generator nor a declared value", and that has no referent: an entry declares where a value lives rather than that one is there, so at evaluation a hand-set entry before its first write and one after it are the same declaration, and refusing on it would refuse the ordinary export.
It is replaced by a run-time refusal — export refuses when the source key is absent from the source file, naming `safix set` and `safix generate` — and the evaluation-time silence is still asserted, beside it, as its sibling.

### Removed

- The shell runtime, `modules/flake/safix/safix.sh`, 2149 lines, and `packages.safix-sh` with it.
  The package set is now `[ "safix" ]` alone.
- The behavioural suite `safix-selftest.sh`, 1741 lines, and the comparative harness `safix-differential.sh`, 2153 lines.
- The python ciphertext readers `sops_recipients.py` and `sops_keys.py`, 81 lines each, and `readers.nix` which packaged them.
  python3 and pyyaml leave this repository's closures entirely.
- `package.nix`, which built the shell runtime, and `checks/differential.nix`, which drove the comparison.
- The nineteen `checks.safix-differential-*` attributes.
  Four survive under new names; see Changed.
- bash, util-linux, diffutils, findutils, gnugrep, gnused and jq leave the check harnesses with the scripts that needed them.

The oracle's service, recorded because retiring it retires nothing else.
At commit `8409f15` the differential gate was green across every subcommand the shell runtime had, over nineteen modes — `clean`, `missing`, `drift`, `orphan`, `unknown`, `norule`, `write`, `refuse`, `guard`, `converge`, `abort`, `pipes`, `generate`, `regenerate`, `genrefuse`, `keygen`, `adduser`, `drills` and `strace` — comparing standard output byte for byte, standard error byte for byte under the plain reporter, exit codes as numbers, and the repository through one projection applied to both sides.
That is a fact about a state of the tree, and facts about past states are what version control holds: the harness, the runtime and the readers are all reachable at `8409f15`.
Keeping the oracle alive would not have preserved that fact; it would have produced a new one on each run, about a pair of runtimes only one of which anyone runs.

### Added

- `crates/safix/tests/`, the integration suite: 66 tests across thirteen targets, driving the built binary against throwaway repositories with real sops, real age, real git and a real `nix-instantiate --parse`.
  Only `nix` is stubbed, by a binary the suite builds itself which asserts the attribute path it was asked for.
  Each of the eighteen retired behavioural modes is one test asserting against a literal — the value that should be at that key, the paths that should be in that commit, the files that should not exist after that abort — rather than against a second implementation.
- `checks.safix-integration`, which compiles the suite once, runs it whole in the sandbox, and leaves the test binaries and the three programs they drive in its output.
  Every check naming one mode runs one test of that build; the runner reads the result line rather than the exit status, because libtest exits zero having run nothing when a filter names no test.
- The suite stages plaintext in a mode-700 directory on tmpfs, verified as tmpfs at runtime rather than assumed, and removed on every exit path including a panicking one.
  A platform without one refuses unless `SAFIX_TEST_DISK_STAGING` says the caller accepts disk-backed staging.

### Changed

- The eighteen `checks.safix-*` behavioural attributes keep their names and change their subject: from a shell script judged against a fixture to the shipped binary judged against a literal.
  A consumer's CI keeps running the check it configured.
- Four differential modes were never comparisons and are re-expressed as single-runtime checks: `safix-differential-abort` becomes `safix-abort-residue`, `-pipes` becomes `safix-value-pipe`, `-strace` becomes `safix-syscall-proof`, and `-drills` becomes `safix-channel-drills`.
  `safix-channel-drills` gains the exit-status channel, which a comparison got for nothing and a single runtime must assert deliberately, and now requires each mutation to be caught by its own channel and by no other.
  Two more single-runtime checks sit beside them with no differential ancestor: `safix-bridge-transfer`, which drives both bridge directions against a clan that records what it was handed, and `safix-memory-backing`, which holds the tmpfs rule against the kernel's own mount table rather than against the probe that enforces it.
- `checks.safix-rs-test` runs `--lib --bins`.
  It had been running every target since the integration suite landed, without the backends those tests need.

## [0.1.0] — unreleased

### Added

- `safix-core`, the runtime as an embeddable library, and `safix`, a thin command over it.
  Both forbid unsafe code.
  Every subcommand is ported: the read paths `list`, `get` and `check`, the write paths `set` and `fix`, the generator graph behind `generate`, and the two that touch custody itself, `keygen` and `adduser`.
- `Secret`, a plaintext value that zeroes on drop, is constructible only by reading a stream, and implements none of `Debug`, `Display`, `serde::Serialize`, `From<String>` or `From<&str>`.
  Those five absences are `const` assertions over a compile-time probe rather than sentences, so adding any of them fails the build.
- The checks `safix-rs-build`, `safix-rs-test`, `safix-rs-clippy`, `safix-rs-fmt`, `safix-rs-deny` and `safix-rs-audit`.
- The nix half read as types: placements, audiences, governed files and recipients, each denying unknown fields, so a field added on the nix side reaches a refusal rather than a reader that keeps working while answering an older question.
- The two ciphertext readers in rust, answering which recipients a document names and which keys it holds without decrypting it.
  The python helpers stay where they are: they are the oracle the rust ones are judged against.
- `SAFIX_ERROR_FORMAT=plain`, which renders a refusal in the shell runtime's shape — `safix: <message>` with two-space-indented continuations, no colour, no diagnostic code, no span.
  It changes the bytes on standard error and nothing else, and the differential harness asserts that.
- `set`, which prompts twice without echoing, writes through `sops set --value-stdin --idempotent`, and commits the one file it wrote.
  The value is JSON-encoded in the process rather than through a `jq` subprocess, and reaches `sops` only down a pipe.
  A write is refused before the operator types anything when the repository is in a state a commit would misrepresent, and refused after encryption and before the rename when the document `sops` produced names recipients the declarations do not — `sops set` takes an existing file's recipients from that file, so a value minted into a drifted file would be wrapped for the audience that used to be, and this commits what it writes.
- A candidate document is prepared beside its target and renamed into place, and is shredded on every path out including a caught signal.
  `SIGINT` and `SIGTERM` exit 130 and 143 after sweeping, and a signal arriving while `sops` holds the candidate open is acted on once `sops` has been waited on and before the rename, so the target file is as it was and nothing reached the history.
- `fix`, which regenerates `.sops.yaml` from the declarations and then re-wraps each governed file to it, in that order because re-wrapping first re-wraps to a policy about to change.
  Without `--yes` it runs one file at a time with `sops` holding the operator's own streams; with `--yes` it re-wraps several at once under a semaphore, bounded by `SAFIX_FIX_CONCURRENCY` (default 4), replaying each file's output in the order the declarations name the files.
  Setting that bound to `1` returns the `--yes` path to inheriting the streams.
- `generate`, which walks the topological order `flake.safix.lib.generatorPlan` computes, one generator at a time.
  Each prompt and each dependency reaches the script as `$in_<name>`, holding the path of an inherited read-only descriptor: a prompt travels down a pipe a thread feeds and a dependency down the one `sops` writes into, so neither value is ever a file.
  The close-on-exec flag comes off the read end alone, immediately before the spawn, and the parent drops its own copy immediately after — which is what keeps a generator that ignores a dependency from blocking the `sops` feeding it.
  The walk is sequential rather than fanned out over independent branches: a prompt is read from one standard input, the commits are the plan's order rather than the scheduler's, and a process spawned between the handover and the exec would inherit what the generator was given.
  One output takes the script's standard output with one echo-shaped trailing newline removed from a single-line value; several take a JSON object keyed by output name, and all of a generator's outputs land in one commit.
  `--regenerate` carries the whole downstream set, lists it, and asks before the first commit rather than after the last.
- `keygen`, which appends an age identity to the file sops reads identities from and never truncates it, prints the public half alone, and refuses to mint for anybody but the caller without `--for-someone-else`.
- `adduser`, which writes one custody record, regenerates the policy that declaration implies, and commits the two — staging the scaffold before the regeneration, because a flake evaluation sees the files git knows about and would otherwise write the policy of a tree without the person just declared.
  The recipient's shape is checked and nothing else; a recipient needing a card, a PIN and a touch is refused for this field because activation decrypts non-interactively.
  Everything past the declaration reaches `flake.safix.onboardingHook`, and no hook configured is a supported configuration.
- `safix --version`, which the shell runtime has no answer for; see "Known differences".
- The differential harness, and the checks `safix-differential-clean`, `-missing`, `-drift`, `-orphan`, `-unknown`, `-norule`, `-write`, `-refuse`, `-guard`, `-converge`, `-abort`, `-pipes`, `-generate`, `-regenerate`, `-genrefuse`, `-keygen`, `-adduser` and `-drills`.
  Each drives the shell runtime and the rust runtime over one fixture fleet and compares standard output byte for byte, standard error byte for byte under the plain reporter, exit codes as numbers, and the repository through one projection applied to both sides.
  `-drills` is what keeps the rest honest: it mutates the rust side once per channel and fails unless each mutation is caught by the channel that exists to catch it.
  `-abort` and `-pipes` are not comparisons and say so: the first holds an interrupted write to leaving nothing behind, the second reads the `sops` process' own command line and environment and holds the value to travelling down a pipe and no other way.
  The write-path comparisons add three assertions to the four channels — no candidate document left beside a target, no key disturbed that `set` was not asked to write, and two substitutions each carrying its own proof, for a side's own commits and its own repository root.
  The commit substitution is positional over that side's own history, because `generate` commits once per generator and a single marker would let a runtime name the wrong one of its own commits and still compare equal.
  `-keygen` is not a byte comparison either: two correct runs mint two different identities, so each side is held to the property — one identity appended, the file readable by its owner alone, its public half printed and its private half not, the repository untouched — and only the rendering is compared with the recipient normalized away.
- `safix-differential-strace`, linux only, which runs one `set` and one `generate` under `strace -f -y` and holds every `write` carrying a fixture value to a descriptor `strace` resolves as a pipe.
  Where `-pipes` shows the two routes the value did not take, this shows the one it did, for both runtimes.
  It carries its own drill: a runtime that writes a value to a regular file has to be caught, and caught by the pipe assertion rather than incidentally by the residue sweep.
  It is linux only because it needs `ptrace`; on other platforms the attribute is a derivation that says it observed nothing.

### Changed

- `packages.safix` is the rust binary.
  The shell runtime becomes `packages.safix-sh`, installed under that name so that holding both in one profile is not a collision over one path.
  It is kept in the tree, built and linted, because it is the oracle every `safix-differential-*` mode compares against: retiring it would retire the evidence that the two agree.

### Unchanged, deliberately

- The nix half.
  `flake.safix.*`, the resolution algebra, the recipient policy renderer and the consumption modules are the consumer-facing option surface and were never in scope; what was replaced is the runtime.
- `modules/flake/safix/sops_recipients.py` and `sops_keys.py`, for the same reason `safix-sh` is kept: they are what the rust readers were judged against.

### Known differences

These were the places the two runtimes were deliberately pinned apart rather than held to agreeing.
They are decisions, not observations, so they outlive the comparison that recorded them.
Each is stated as what this runtime does, with the behaviour it diverged from named as history and the check that holds it today named where one does.

- `list` renders sorted, as everything else in this runtime does.
  The shell runtime rendered in the placement document's own key order; the two coincided over `nix eval --json`, which emits every attribute set sorted.
  `safix-get-list` asserts the rows and the order.
- The `list` table is aligned by character count.
  The shell runtime piped through `column -t`, which aligns by display width; every field but a generator's description is drawn from the resolver's alphabet, so the two parted company only over a non-ASCII description.
  `safix-get-list` asserts the column offsets.
- A governed path holding something that is not a YAML document is not reported by the key reader; the recipient half of the report does speak about it.
  This was true of both runtimes and is a property of reading a document's shape without decrypting it.
- A nix half declaring a field this runtime does not read is refused.
  Every schema it reads denies unknown fields, where the shell runtime's `jq` expressions selected the fields they knew and ignored the rest — so a field added on the nix side reaches a refusal here rather than a reader that keeps working while answering an older question.
  The refusal's rendering is held by the `nix_schema_mismatch` snapshot.
- `safix --version` prints the package name and version on standard output and exits zero.
  The shell runtime reached its unknown-subcommand refusal and exited 1.
  A strictly wider surface rather than a different answer to a question both were asked, and the convention for a compiled binary.
  `safix-integration` asserts it; `safix-differential-unknown`, which pinned it before, went with the oracle.
- `fix` without `--yes` hands `sops updatekeys` the run's own standard input, so its confirmation is answerable.
  The shell runtime drove its re-wrap loop with `done < <(jq -r '.managed[]' ...)`, so `sops` inherited the pipe carrying the governed file names and read its confirmation from there: the answer to one file's prompt was the next file's name, which is never `y`.
  What is asserted today is the convergence rather than the interactive confirmation — `safix-governed-extras` runs `fix --yes` and holds `check` to having nothing left to report.
  The interactive path is exercised by no check; that is a gap this change did not close.
- `SIGINT` and `SIGTERM` during `set` exit 130 and 143, having swept the candidate document and written nothing.
  The shell runtime responded to neither: at a prompt, `bash` restarted the `read` the interrupt returned from and deferred its `trap 'exit 130' INT` while the stream stayed open, so the run kept waiting; during encryption, a non-interactive `bash` waiting for a foreground command ignored `SIGINT` outright, so the run wrote, committed and exited zero.
  `safix-abort-residue` holds all four windows, and `safix-abort` holds the two the behavioural suite covered.
- A git that exits non-zero is a refusal like any other: `safix: git <arguments> failed`, and exit 1 whatever git exited with.
  The shell runtime ran under `set -e` and exited with git's own status, saying nothing of its own.
  The extra line names the subcommand that stopped the run, which git's own message — about a lock file — does not.
  The refusal's rendering is held by the `git_command_failed` snapshot; `safix-differential-write`, which drove it under two git statuses end to end, went with the oracle, and no check drives it end to end today.
- The two entries are read sequentially from standard input, whether it is a pipe or a regular file.
  The shell runtime re-opened `/dev/stdin` for each read, which yields another handle on a pipe but a fresh description at offset zero on a regular file — so over a file its confirmation was the first line read a second time, and the double entry stopped checking anything.
  The checks feed a pipe, so the seekable case is exercised by no check; it was a property of the retired runtime's re-opening and this runtime has no such branch.
