---
title: "Upstream survey, 2026-12: agenix"
---

# agenix

This note surveys [agenix](https://github.com/ryantm/agenix) for safix at upstream `60b6a60` and safix at `0ace998` (2026-12-16, the 0.6.1 preparation tree).
Upstream paths are relative to `/home/sernl/ghq/github.com/ryantm/agenix` at `60b6a60` unless a tag is named.
safix paths are relative to the safix repository root.
A claim marked [INFERENCE] was reasoned from code that was read but not run.

safix does not depend on agenix.
It migrates from it (`safix migrate` with `deploymentTarget = "agenix"` writes `age.secrets` declarations, `crates/safix-core/src/migrate.rs:622-655`) and competes with it.

## Range surveyed

The 2026-11 survey covered agenix from `b027ee2` (2026-02-03) to `5e5b88a` (2026-10-20), 28 commits, as a list of changes ranked by relevance (`docs/notes/research/upstream-survey-2026-11.md:392-537`).
It did not inventory agenix's features, so the feature inventory below is the first full one.

| | Commit | Date | Note |
| --- | --- | --- | --- |
| Old | `5e5b88a` | 2026-10-20 | "fixup: disable `noswap` when inside a container (#456)" |
| New | `60b6a60` | 2026-11-28 00:46 +0100 (2026-11-27 UTC) | "fix: add correct agenix version in agenix.nix (#462)" |

`git rev-list --count 5e5b88a..60b6a60` is 1.
The latest tag is `0.18.0` (`9353cb2`, 2026-09-27); `git rev-list --count 0.18.0..60b6a60` is 9, so nine commits on `main`, including the tmpfs change, are in no release.

Coverage.
I read in full, at `60b6a60`: `modules/age.nix`, `modules/age-home.nix`, `pkgs/agenix.sh`, `flake.nix`, `README.md`, `doc/reference.md`, `doc/tutorial.md`, `doc/features.md`, `doc/rekeying.md`, `doc/overriding-age-binary.md`, `doc/threat-model-warnings.md` and `doc/problem-and-solution.md`.
I read the one new commit with `git show 60b6a60`.
I did not read `test/`, `contrib/`, the install-method pages under `doc/`, or `pkgs/agenix.nix` beyond its version line.
The clone is shallow at `b027ee2` (`.git/shallow`), which does not affect this range.

On the safix side I read `docs/guides/migrating-from-sops-nix-and-agenix.md`, `docs/reference/migration-plan.md`, `docs/reference/profile-options.md`, the CLI reference pages, `docs/reference/environment.md`, and the code cited below.

## Changes upstream since the last survey

### 60b6a60: the package reports its real version

`pkgs/agenix.nix:21` changes `version = "0.15.0"` to `version = "0.18.0"`.
The version is substituted into `agenix.sh` (`@version@`, `pkgs/agenix.sh:39`), so `agenix -h` now prints `agenix version: 0.18.0`.
At the `0.18.0` tag the line still read `0.15.0` (`git show 0.18.0:pkgs/agenix.nix`, line 22), which confirms what the 2026-11 survey marked [INFERENCE] (`docs/notes/research/upstream-survey-2026-11.md:426`).
A user who checks `agenix -h` on the 0.18.0 tag sees 0.15.0; only a `main` build after `60b6a60` reports 0.18.0, and that build also carries the untagged tmpfs mount.

Effect on safix: none.
safix states its agenix floor as "agenix 0.18.0 or later" (`docs/guides/migrating-from-sops-nix-and-agenix.md:98`, `docs/reference/migration-plan.md:154`, `crates/safix/src/usage.rs:1089-1090`) and never runs `agenix` or reads its version string; `rg -n -i agenix crates --type rust` finds only the migration emitter, its tests, the SSH-tag test comment and the editor-hardening comment.

### Earlier changes, re-checked against safix now

The 2026-11 survey's four headline findings were each acted on in safix.
I re-read the current safix side for each:

- Early-user secrets: the agenix target now publishes a root-owned `neededForUsers` entry without the flag, with the reason stated (`docs/reference/migration-plan.md:148-152`, `docs/guides/migrating-from-sops-nix-and-agenix.md:94`).
  Upstream's ordering is unchanged at `60b6a60`: `users.deps = [ "agenixInstall" ]` (`modules/age.nix:406`) and `before = [ "systemd-sysusers.service" ]` (`modules/age.nix:346`).
- SSH recipient tags: `safix check` compares a raw age file's SSH stanzas with the declared SSH recipients by tag, using agenix's method (`crates/safix-core/src/age_header.rs:280-289`, `crates/safix-core/src/check.rs:787-815`, `docs/guides/inspectable-recipients.md:17-19,62-64`).
- The `noswap` fallback: safix now falls back to ramfs, not a swappable tmpfs (`crates/safix-core/src/install.rs:1704-1709`, `docs/reference/profile-options.md:406`).
- The nix-darwin group default: every agenix entry names a group, using agenix 0.18.0's own default expression (`crates/safix-core/src/migrate.rs:735-760`, matching `modules/age.nix:222`).

Upstream's untagged mount change (`847720f`, `5e5b88a`) is still the code at `60b6a60` (`modules/age.nix:35-61`): tmpfs with `noswap` on kernels 6.4 and later outside containers, ramfs otherwise.
safix's own installer is unaffected; safix documents nothing about agenix's mount.

## Feature inventory

Each feature is as agenix's current docs and code present it, followed by safix's position.

### Rules file and recipients

agenix-rules.nix.
A Nix file mapping each `.age` path to `publicKeys` and an optional `armor` (`doc/tutorial.md:15-33`), read only by the CLI with `nix-instantiate --eval` (`pkgs/agenix.sh:190-196`).
Discovery: `AGENIX_RULES`, then legacy `RULES`, then `agenix-rules.nix` in the working directory or a parent, then `secrets.nix` in the working directory only, with a deprecation warning for the legacy forms (`pkgs/agenix.sh:128-175`).
Relative secret paths resolve from the rules file's directory (`pkgs/agenix.sh:176`).
safix: different mechanism.
Recipients are declared per person and machine, the audience is derived from who holds and is granted each value, and `safix fix` writes `.sops.yaml` from it (`docs/concepts/model.md:13-18`, `README.md:81-93,147`).
safix computes the file path from the audience (`docs/concepts/model.md:27-38`) instead of taking one per rule.

Recipient kinds.
agenix passes each `publicKeys` string to `age --recipient` (`pkgs/agenix.sh:262-267`), so anything `age` accepts works: SSH ed25519 and RSA keys, X25519 recipients, and plugin recipients when the plugin is on `PATH` (age runs `age-plugin-<name>` by bare name, FiloSottile/age `plugin/client.go:428-434` at `27282b6`).
The docs name SSH keys from `ssh-keyscan` and GitHub `.keys` pages (`doc/features.md:3-5`, `doc/tutorial.md:14,34-36`).
safix: has it, with limits.
A recipient's shape may be X25519, hybrid `age1pq1…`, `ssh-ed25519`, `ssh-rsa` or `pgp:` (`crates/safix-core/src/adduser.rs:252-284`, `crates/safix-core/src/ciphertext.rs:731-741`).
A person's primary recipient may not be a card (`docs/reference/refusals.md:186`); a card goes in `recoveryRecipients` (`docs/reference/declarations.md:461-479`).
Machine recipients are documented as the `ssh-to-age` form of the host's ed25519 key (`docs/reference/declarations.md:573-577`, `docs/guides/unattended-hosts.md:24-30`).

### CLI

`agenix -e FILE` edits with `$EDITOR` in a `mktemp -d` directory, skips re-encryption when the buffer is unchanged, and creates missing parent directories (`pkgs/agenix.sh:225-279`).
safix: has it, as `safix edit`, staged on a verified memory-backed filesystem, with vim and nvim hardening, refusing an empty buffer (`docs/reference/cli/writing-values.md:170-201`).
A difference: agenix edits any path its rules name; `safix edit` takes an entry name or picks from the entries the person holds (`docs/reference/cli/writing-values.md:173,199`).

Piped input to `-e` replaces the secret without decrypting it first, so a writer who is not a recipient can replace a value (`pkgs/agenix.sh:234-249`, `doc/tutorial.md:43-49`).
safix: has piped `set` (`docs/reference/cli/writing-values.md:69-71`), but not the one-way property.
`write_candidate` decrypts an existing whole-document value before writing to compare it, and decrypts the result afterwards to verify it (`crates/safix-core/src/set.rs:404-420`), so the writer must be able to open the file.

`agenix -r` re-encrypts every file in the rules to its current recipients, always rewriting because age output is randomised (`pkgs/agenix.sh:281-290`, `doc/rekeying.md:10-13`).
safix: has it, as `safix fix`, which re-wraps every governed file to its declared audience and leaves a raw age file alone while its audience record matches (`docs/reference/cli/drift-and-convergence.md:83-109`, `docs/concepts/storage-layout.md:83-85`).

`agenix -d FILE` decrypts to standard output (`pkgs/agenix.sh:106-116,422`).
safix: has it, as `safix get`, with an access-log record (`docs/reference/cli/reading-values.md:18-29`).

`agenix -i KEY` names the identity; without it the CLI tries `~/.ssh/id_rsa` and `~/.ssh/id_ed25519` (`pkgs/agenix.sh:84-97,208-219`).
safix: different mechanism.
The age identity file comes from `SOPS_AGE_KEY_FILE`, `SAFIX_AGE_KEY_FILE` or `~/.config/sops/age/keys.txt`, and SSH keys only from `SAFIX_AGE_SSH_KEY_PATHS` (`docs/reference/environment.md:71-102`).
Raw age decryption passes only those explicit identities to `age` (`crates/safix-core/src/ciphertext.rs:287-299`).
For SOPS formats, safix runs sops with the operator's environment by default (`inherit_environment: true`, `crates/safix-core/src/ciphertext.rs:127-132`), and sops 3.13.3 itself falls back to `~/.ssh/id_ed25519` and `~/.ssh/id_rsa` (getsops/sops `age/keysource.go:323-377` at `v3.13.3`) [INFERENCE: that the fallback reaches a safix-launched sops was not run].
safix's identity page does not mention that fallback.

`agenix -c` compares SSH recipient tags in each header with the rules without decrypting, flags missing, extra and duplicate recipients, and fails on any non-SSH recipient (`pkgs/agenix.sh:292-415`, `doc/reference.md:367-374`).
safix: has it, inside `safix check`, with a note for a tag-only match and a separate finding for an unverifiable roster (`docs/guides/inspectable-recipients.md:17-19,62-64`, `crates/safix-core/src/check.rs:787-815`).

`armor = true` in a rule makes the CLI write ASCII-armored age (`pkgs/agenix.sh:194-196,259-261`).
safix: lacks writing it.
safix's raw age write runs `age --encrypt --recipient …` with no `--armor` (`crates/safix-core/src/ciphertext.rs:1110-1116`).
safix reads armored files in the installer and in `check` (`crates/safix-core/src/install.rs:1241-1246`, `crates/safix-core/src/age_header.rs:66-70`).

`-v` turns on shell tracing (`pkgs/agenix.sh:117-120`).
safix: not applicable; safix is not a shell script.

### NixOS and nix-darwin module, `modules/age.nix`

| agenix option | Where | safix |
| --- | --- | --- |
| `age.enable`, default true when a secret is enabled | `modules/age.nix:243-245` | Has it: `safix.enable` (`docs/reference/profile-options.md:20-24`) |
| `age.verbosity`, four levels | `modules/age.nix:257-271` | Different: opt-in log classes `safix.installer.log` (`docs/reference/profile-options.md:371-375`) |
| `age.ageBin` | `modules/age.nix:247-256` | Different: `SAFIX_AGE` and the other tool variables, settable through `safix.installer.environment` (`docs/reference/environment.md:120-148`) |
| `age.secrets.<n>.enable` | `modules/age.nix:177-181` | Different: `perHost.<host>.omit` and `perTag` scopes (`docs/reference/declarations.md:517-551`) |
| `age.secrets.<n>.file` | `modules/age.nix:190-195` | Different: resolved from declarations; `safix.importedSecrets.<n>.sopsFile` for explicit sources (`docs/reference/profile-options.md:71-76,101-105`) |
| `age.secrets.<n>.name` | `modules/age.nix:182-189` | Has it: `safix.secrets.<n>.name` (`docs/reference/profile-options.md:83-87`) |
| `age.secrets.<n>.path` | `modules/age.nix:196-205` | Has it: `safix.secrets.<n>.path`; declared per entry and per scope (`docs/reference/profile-options.md:95-99`, `docs/reference/declarations.md:559-563`) |
| `age.secrets.<n>.mode`, default `0400` | `modules/age.nix:206-212` | Has it, same default (`docs/reference/profile-options.md:114-118`) |
| `age.secrets.<n>.owner`, default `"0"` | `modules/age.nix:213-219` | Has it: `owner` or `uid` (`docs/reference/profile-options.md:120-136`) |
| `age.secrets.<n>.group`, default the owner's group or `"0"` | `modules/age.nix:220-229` | Has it: `group` or `gid`, default gid 0, with no lookup of the owner's group (`docs/reference/profile-options.md:126-142`) |
| `age.secrets.<n>.symlink`, default true; false copies the file to `path` | `modules/age.nix:230-232`, `doc/reference.md:162-185` | Lacks the copy form: an explicit path is always a link into the generation (`crates/safix-core/src/install.rs:540-545`) |
| `age.identityPaths`, default the rsa and ed25519 entries of `services.openssh.hostKeys` when sshd is enabled, fixed paths on darwin | `modules/age.nix:301-328` | Different: `safix.identity.keyFile`, `sshKeyPaths`, `gnupgHome`, and `deriveHostKeys`, which derives ed25519 host keys only (`docs/reference/profile-options.md:236-265`) |
| `age.secretsDir`, `/run/agenix` | `modules/age.nix:279-285` | Has it: `safix.installer.symlinkPath`, `/run/safix` (`docs/reference/profile-options.md:383-387`) |
| `age.secretsMountPoint`, `/run/agenix.d` | `modules/age.nix:286-300` | Has it: `safix.installer.secretsMountPoint`, `/run/safix.d` (`docs/reference/profile-options.md:377-381`) |
| `age.sshKeyPaths`, renamed | `modules/age.nix:239` | Not applicable |

Identity handling at activation.
agenix skips identity paths that are unreadable or empty and warns, rather than failing, when none is left (`modules/age.nix:105-113,133-135`); the unit ends with `true` so a failed test does not fail it (`modules/age.nix:355-356`).
safix: different.
An unreadable SSH key is skipped (`docs/reference/profile-options.md:246`); at home scope a missing identity refuses the switch (`README.md:264`).

Store and generations.
agenix makes a numbered generation under the mount point, links `secretsDir` to it, and deletes the previous one (`modules/age.nix:62-76,137-151`).
The mount is tmpfs with `noswap` on kernels 6.4 and later outside containers and ramfs otherwise, on `main` only (`modules/age.nix:35-61`); on darwin it is an HFS RAM disk made with `hdiutil` (`modules/age.nix:36-44`).
The mount point and generation are chowned to `keys`, or `admin` on darwin (`modules/age.nix:78-83`).
safix: has it, differently.
ramfs by default, tmpfs with `noswap` on request with a ramfs fallback, `keepGenerations` retained (`docs/reference/profile-options.md:350-354,401-413`); on darwin a tmpfs with a 128 MB ceiling, which can be paged to encrypted swap (`docs/reference/profile-options.md:450-458`).

Ordering with users.
With activation scripts, agenix decrypts every secret before `users` and chowns after `users` and `groups`, and exposes an `agenix` step others can depend on (`modules/age.nix:389-421`).
With sysusers or userborn, `agenix-install-secrets` runs before `systemd-sysusers.service` and `agenix-chown` after it (`modules/age.nix:340-384`).
So every secret, whatever its owner, exists root-owned before users are created.
safix: different mechanism.
Only entries marked `neededForUsers` are installed before user creation, root-only, in a separate store; every other entry is installed after users exist, already owned (`modules/consume/installer.nix:190-270`, `docs/reference/profile-options.md:158-162`).

Initrd.
agenix has no initrd secrets; the only `initrd` in the tree is a comment about activation timing (`modules/age.nix:341-342`).
safix has none either (`rg -i initrd modules docs` finds nothing outside research notes).

Plugins and hardware keys.
agenix documents no age plugins, YubiKey, FIDO2, TPM or Secure Enclave support (`rg -i 'plugin|yubikey|fido|tpm'` over the tree finds nothing).
The activation decrypts with `age -i <path>` (`modules/age.nix:121-123`) and the sysusers unit's `path` is `pkgs.mount` alone (`modules/age.nix:349`), so a plugin identity on a host works only if the plugin is otherwise on the activation `PATH` or `ageBin` is a wrapper [INFERENCE].
The CLI encrypts to plugin recipients when the plugin is on the operator's `PATH` [INFERENCE from age's bare-name lookup above].
safix: has more.
`safix.installer.agePlugins` puts plugins on the installer's `PATH` (`docs/reference/profile-options.md:395-399`), the packaged command appends `age-plugin-yubikey` to `PATH` (`modules/flake/rust.nix:94-102,149`), and `safix enroll` provisions a YubiKey identity end to end (`docs/reference/cli/people-and-identities.md:178-244`).
FIDO2 hmac-secret keys are not enrolled (`docs/guides/hardware-keys.md:73`); TPM and Secure Enclave plugins are not mentioned in safix's docs.

### Home Manager module, `modules/age-home.nix`

Options: `age.enable`, `age.verbosity`, `age.package` (`modules/age-home.nix:195`), `age.secrets.<n>` with `enable`, `name`, `file`, `path`, `mode` and `symlink` but no owner or group, `age.identityPaths` defaulting to `~/.ssh/id_ed25519` and `~/.ssh/id_rsa` (`modules/age-home.nix:221-236`), `age.secretsDir` and `age.secretsMountPoint` under `$XDG_RUNTIME_DIR` or the darwin user temporary directory (`doc/reference.md:291-353`).
It runs as a user systemd service on Linux and a launchd agent on darwin (`modules/age-home.nix:264-289`).
It skips unreadable identities but, unlike the NixOS module, not empty ones (`modules/age-home.nix:55-60`).
safix: has it, as the home-manager module, with no default identity: `safix.identity.sshKeyPaths` defaults to `[ ]` (`docs/reference/profile-options.md:242-246`) and the module requires some identity to be configured (`modules/consume/home.nix:18`).

### Flake outputs

`nixosModules`, `darwinModules` (the same `age.nix`), `homeManagerModules`, `overlays.default`, `packages.<system>.agenix` and `formatter` (`flake.nix:33-55`).
safix: has the equivalents, plus `flakeModules.default` for flake-parts (`README.md:160-197,282-284`).

### Things agenix does not have that safix does

For completeness of the comparison and not as adoption candidates: restart and reload units, templates, generators, rotation deadlines, an access log, drift checking of SOPS recipients, a non-Nix mode with `safix.toml`, and password-manager sync (`docs/reference/profile-options.md:144-156,164-226`, `docs/reference/cli/generating-and-rotating.md`, `docs/reference/cli/password-managers.md`).

## What an agenix user would miss moving to safix

Each item was checked on both sides as cited.

1. No reader for an agenix setup.
   `safix migrate` reads one hand-written JSON plan and nothing else (`docs/guides/migrating-from-sops-nix-and-agenix.md:10-11`, `docs/reference/migration-plan.md:10-12`) and reads neither `agenix-rules.nix` nor `age.secrets` (`docs/guides/migrating-from-sops-nix-and-agenix.md:116-117`).
   An agenix user writes one plan entry per `.age` file by hand.
2. Migrated values are not governed until declared.
   The `safix` target writes `safix.importedSecrets` (`crates/safix-core/src/migrate.rs:628-631`), whose entries declare no recipient policy (`docs/reference/profile-options.md:71-76`).
   Bringing them under `fix` and `check` means declaring each name and writing its value again, for example by piping `agenix -d` into `safix set`.
3. One-way writes.
   An agenix writer who is not a recipient can replace a value from a pipe (`pkgs/agenix.sh:234-249`); safix decrypts the file to verify every write (`crates/safix-core/src/set.rs:404-420`).
4. RSA host keys.
   agenix decrypts with a host's RSA key by default (`modules/age.nix:309-312`); safix derives only ed25519 host keys (`docs/reference/profile-options.md:254-259,470`) and documents machine recipients as the `ssh-to-age` form of the ed25519 key (`docs/reference/declarations.md:573-577`).
   An RSA key named explicitly in `sshKeyPaths` was not tested here.
5. Default SSH identities for the operator.
   agenix's CLI and Home Manager module use `~/.ssh/id_ed25519` and `~/.ssh/id_rsa` without configuration (`pkgs/agenix.sh:208-219`, `modules/age-home.nix:221-236`); safix's raw age path uses no SSH key unless `SAFIX_AGE_SSH_KEY_PATHS` names one, and its home-manager module has no default identity (`crates/safix-core/src/ciphertext.rs:287-299`, `docs/reference/profile-options.md:242-246`).
6. Copying a secret instead of linking it.
   `symlink = false` serves programs that refuse symlinks, Elasticsearch in agenix's example (`doc/reference.md:162-185`); safix always links (`crates/safix-core/src/install.rs:540-545`).
7. Armored output.
   `armor = true` has no safix equivalent (`crates/safix-core/src/ciphertext.rs:1110-1116`).
8. Implicit early availability.
   Under agenix every secret exists before users are created (`modules/age.nix:346,406`); under safix only entries marked `neededForUsers`, and those must be root-owned (`docs/reference/profile-options.md:158-162`, `docs/reference/migration-plan.md:113`).
   A `hashedPasswordFile` that worked unmarked under agenix needs the flag under safix.
9. Editing any file a rule names, including one no host reads.
   `safix edit` takes an entry name or picks from the entries the person holds (`docs/reference/cli/writing-values.md:173,199`); what it does with an undeclared name was not checked.
10. Owner's group by default.
    agenix defaults `group` to the owner's primary group (`modules/age.nix:220-229`); safix defaults to gid 0 (`docs/reference/profile-options.md:138-142`).

## Candidates for adoption

1. Plan generation from agenix's own files.
   A user gains a migration without one hand-written entry per file.
   Cost: a new, non-breaking subcommand or flag that evaluates the rules file with `nix-instantiate` the way agenix does (`pkgs/agenix.sh:190-196`) and optionally a host's `age.secrets` for deployment metadata, then writes a plan for review; roughly a module beside `crates/safix-core/src/migrate.rs` and a few hundred lines with tests.
   Security: the rules file is evaluated Nix code, as it already is when agenix runs; the output is a plan the user reads before `safix migrate` runs.
   Recommendation: needs the owner's decision, because it is the largest migration gap and also a scope commitment to track agenix's rules format.
2. Copy delivery for programs that refuse symlinks.
   A user gains agenix's `symlink = false`.
   Cost: a field on the entry and manifest, a copy path in `publish_generation` (`crates/safix-core/src/install.rs:529-560`), and removal of stale copies, which agenix leaves to the user (`doc/reference.md:166-170`); not breaking.
   Security: a copy outside the generation store is not removed with the generation and may land on a disk filesystem.
   Recommendation: needs the owner's decision.
3. One-way writes by a non-holder.
   Recommendation: do not adopt.
   safix's write verifies by decryption (`crates/safix-core/src/set.rs:413-420`) and a value is written by a person who holds it (`docs/concepts/model.md:13-18`); dropping the verification removes the guarantee that a write preserved the value.
   Name the difference in the migration guide instead.
4. Armored raw age output.
   A user gains text diffs of ciphertext.
   Cost: one argument in `ciphertext::write` and a per-entry setting; not breaking.
   Recommendation: do not adopt unless a consumer needs it; `check` and the installer already read armor.
5. Default `~/.ssh` identities for the CLI.
   Recommendation: needs the owner's decision.
   safix chooses identities explicitly (`docs/reference/environment.md:71-102`), but for SOPS formats sops 3.13.3 appears to fall back to `~/.ssh` anyway (see the CLI section), so the two formats may already behave differently; at minimum the identity page should say what sops does.
6. RSA host keys in `deriveHostKeys`.
   Recommendation: do not adopt without a request; agenix includes them (`modules/age.nix:311`), but safix's machine recipient is the `ssh-to-age` form of an ed25519 key.

## Corrections owed in safix now

- `docs/notes/research/upstream-survey-2026-11.md:426` marks the 0.18.0 tag's version string as [INFERENCE]; `git show 0.18.0:pkgs/agenix.nix` line 22 confirms `0.15.0`, and `60b6a60` fixed it.
  This is a research record, so the correction belongs in a note rather than an edit.
- `docs/notes/research/zero-knowledge-vault.md:108` says "safix's own installer drives `sops decrypt`" and that reading age-native files "means an agenix-style activation module".
  The installer accepts raw age, binary or armored (`crates/safix-core/src/install.rs:1241-1246`), and decrypts it with `age` (`crates/safix-core/src/ciphertext.rs:285-289`); `safix.secrets.<n>.format = "age"` selects it (`docs/reference/profile-options.md:107-112`).
- None of safix's statements about agenix itself is false at `60b6a60`: the floor (`docs/guides/migrating-from-sops-nix-and-agenix.md:98`), the ordering (`docs/reference/migration-plan.md:150-151` against `modules/age.nix:26-33,346,406`), the group default (`docs/reference/migration-plan.md:153` against `modules/age.nix:222`) and the rules-file rename and discovery (`docs/guides/migrating-from-sops-nix-and-agenix.md:116-121` against `pkgs/agenix.sh:128-175`) all match.

## Not established

- Whether an RSA private key named in `safix.identity.sshKeyPaths` decrypts at activation; not tested.
- Whether sops 3.13.3 launched by safix actually uses `~/.ssh/id_ed25519` for a SOPS-format read; reasoned from `age/keysource.go` and `ciphertext.rs`, not run.
- Whether a plugin identity works on an agenix host without extra `PATH` wiring; agenix's activation-script `PATH` was not traced.
- The observed userborn ordering in `docs/reference/migration-plan.md:152` was not re-run against `60b6a60`; the module lines it depends on are unchanged.
- The test suite under `test/` and the install pages under `doc/` were not read.
