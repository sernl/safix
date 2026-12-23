---
title: "Upstream survey, 2026-12: clan-core"
---

## Range surveyed

The previous survey ([upstream-survey-2026-11.md](../upstream-survey-2026-11.md), table row and section "Survey: clan-core") ended at `dbae21013aca` (committed 2026-10-26).
This survey covers `dbae21013aca` to `92018e8e57d6` (committed 2026-12-23) in the read-only copy at `~/ghq/git.clan.lol/clan/clan-core`.
`git log --oneline dbae21013..92018e8e5` lists 114 commits, merges included.
The copy is shallow but holds both ends, so the delta was read with `git log`, `git diff` and `git show` rather than through the forge.
Anchors into clan-core are at `92018e8e5` unless marked otherwise; anchors into safix are at the working tree on 2026-12-24.

Read in full, as diffs over the range:

- `pkgs/clan-cli/clan_cli/vars/{cli,list}.py`, `pkgs/clan-cli/clan_lib/vars/{list,generate,generator}.py`, `pkgs/clan-cli/clan_lib/vars/secret_modules/age.py`.
- `pkgs/clan-cli/clan_cli/secrets/{secrets,sops,types}.py`, `pkgs/clan-cli/clan_lib/{cmd,errors}/__init__.py`.
- `nixosModules/clanCore/vars/secret/{age.nix,age-store-path.nix,age-source-path.nix,age-runtime-path.nix}`.
- `docs/src/releases/next.md`, `docs/src/guides/vars/{intro-to-vars,age/age-backend,vars-troubleshooting}.md`.
- `pkgs/clan-cli/clan_lib/machines/update.py`, to establish that it is deployment and out of scope.

Confirmed unchanged over the range by `git diff --stat dbae21013 92018e8e5` on the path: `clan_lib/sandbox_exec/`, `modules/clan/` (generator options, vars settings, `secrets.nix`), `nixosModules/clanCore/vars/interface.nix`, `clan_lib/vars/{get,set,check,fix,var,_types,prompt,graph,keygen,export_vars,import_vars}.py`, `clan_lib/vars/migrations/`, `clan_cli/vars/{get,set,check,fix,cp,keygen,upload,export_cmd,import_cmd,generate}.py`, `clan_cli/secrets/{users,groups,machines,key,import_sops}.py`, `clan_cli/machines/list.py`, `clan_cli/cli.py`, `clanServices/{users,sshd}`.

Sampled by commit subject only, as outside secrets: the `data-mesher`, `disko`, `nix-darwin`, `nixpkgs`, `sops-nix`, `treefmt-nix` and `flake-parts` input bumps, `clanServices/dm-dns`, `clanServices/monitoring`, the btrfs disk templates, the installer ISO, `clan-site` navigation, CI action fixes, and `clan machines install` running nixos-anywhere once.

The feature inventory below reads the current docs and code as a whole, not only the delta.

## Changes upstream since the last survey

### `clan vars list` without a machine prints a tree (PR #5012, `4c92d4876`, `4db0afa87`, `adbaeeac0`, `e2c2e2f67`, `1ec337af1`, `b56e66e34`)

Upstream:

- The machine argument became optional (`clan_cli/vars/list.py:194-201`, `nargs="?"`).
- Without it, the command prints every var of the clan as a coloured tree under the headings `Shared`, `Per-Machine` and `Per-Export`, each var marked `●` secret or `○` public, with its deploy targets, `no-deploy`, and `not generated` (`clan_cli/vars/list.py:184-188`, `render_clan_vars` above it; help text `clan_cli/vars/cli.py:86-92`).
- The data comes from evaluated generators across every machine plus the flake-level `PerExport` generators (`clan_lib/vars/list.py:41-64`, `get_clan_generators`, which calls `get_flake_generators`).
- No value is printed; colours are off when standard output is not a terminal or `NO_COLOR` is set (`clan_cli/vars/list.py:16`).
- A `clan vars show` command was added (`aa8267810`) and removed again (`4c92d4876`) inside the same PR; the net range adds no `show`.
- A reverted commit inside the same PR (`e5c6d1f44`) records that `clan --flake /x vars list m1`, with `--flake` before the subcommand, dropped the flag at the time; `clan_cli/cli.py` is unchanged across the range.

With a machine, the output is unchanged: `print("\n".join(sorted(str(var) for var in all_vars)))` (`clan_cli/vars/list.py:189-191`), each line `f"{self.id}: ********"`, `f"{self.id}: {self.printable_value}"` or `f"{self.id}: <not set>"` (`clan_lib/vars/var.py:79-88`, not in the diff), and `get_machine_vars` (`clan_lib/vars/list.py:11-37`) is the same function as before.

Effect on safix:

- What safix parses is unaffected. `Clan::list` always passes the machine, after `--flake`, and keeps the text before the first `": "` of each non-empty line (`crates/safix-core/src/clan.rs:469-498`).
- One sentence in safix is now too broad: `clan.rs:35-38` says `vars list` "can never surface a var declared under a `PerExport` generator, on any machine: the selector `vars list` queries never reaches the disjoint flake-level attribute".
  That still holds for `clan vars list <machine>`, the only form safix runs, but the machine-less form now reaches exactly that attribute. See Corrections.
- The refusal for an unresolved shared mapping tells the operator to check "what any machine sees with `clan vars list <machine>`" (`crates/safix-core/src/error/prose.rs:1538-1553`, `docs/reference/refusals.md:242`).
  The machine-less form now lists shared vars under `Shared` directly. See Candidates.

### clan's age and sops children keep the operator's terminal (PR #8495, `8f74e5343`)

Upstream:

- `sops_run` now passes `needs_user_terminal=True` (`clan_cli/secrets/sops.py:310-315`), and so does every `age --decrypt` the age backend runs (`clan_lib/vars/secret_modules/age.py:463-483`).
- In `clan_lib/cmd/__init__.py:401`, that flag means the child is not started in a new session (`start_new_session=not options.needs_user_terminal`), so it keeps the controlling terminal.
- The commit's reason: "age-plugin-1p authenticates through the 1Password CLI, which ties an approval to the terminal, so every decryption needed a new one."

Effect on safix:

- `Clan::read` and `Clan::write` spawn clan with plain `Command` and no session change (`crates/safix-core/src/clan.rs:165-226`, `:376-448`); safix calls `setsid` only inside the enrollment pseudo-terminal wrapper (`crates/safix-core/src/enroll/pty.rs:209`).
  A `safix sync clan` run from a terminal therefore now gives a clan-launched age plugin a controlling terminal it can prompt on, where before clan's own session change removed it.
  That a hardware or 1Password plugin then completes a `safix sync clan` run is not established; see Not established.
- No argument, output or message safix depends on changed.

### age backend: machine keys decrypted only when needed, at most once (PR #8496, `10dc1cd5d`, `eacdac92a`, `45e318bfe`, `0e500c275`, `fecdef779`)

Upstream:

- `SecretStore.get` (`clan_lib/vars/secret_modules/age.py:556-617`) now reads the `.age.recipients` sidecar first and tries only the machine keys listed there, then the user identity, then the remaining machine keys (`:600-613`, `_may_be_recipient` at `:620-625`).
- Decrypted machine keys are cached per store (`:353`, `:378-379`, `:396`) and shared across all stores of one `clan` process (`clan_lib/vars/generate.py:152-172`).
- `_set` now deletes a stale sidecar when a var becomes deployed per-machine (`age.py:545-554`), and `delete` removes the sidecar with the secret (`:642-651`).
- The error text when nothing decrypts is unchanged: "Cannot decrypt secret {generator}/{name}: neither machine key nor user identity could decrypt it".

Effect on safix:

- None on what safix parses or calls.
- The cache lives for one `clan` process. safix runs one `clan vars get` per mapping, and for a shared mapping one per candidate machine until one resolves (`crates/safix-core/src/bridge.rs`, `Addressing`, described in `docs/guides/syncing-password-managers.md:111`), so the cache does not span a safix run; with an identity that prompts, each such process may prompt. See Candidates.

### age backend on NixOS: users-phase and unit ordering (PRs #8494, #8497; `13b5fb432`, `97f3aa5bf`, `cb38c63c3`, `f7d1dbe45`)

Upstream:

- Users-phase secrets are no longer `chown`ed, because "Users-phase secrets are decrypted before /etc/passwd exists, so `chown root:root` fails with 'invalid user'" (`13b5fb432`; `nixosModules/clanCore/vars/secret/age.nix:72-78`).
- A new assertion refuses a deployed users-phase secret not owned `root`/`0` with group `root`/`0` (`age.nix:258-281`).
- `age-decrypt-secrets` is now ordered after `local-fs.target`, before `sysinit.target`, `sysinit-reactivation.target` and `shutdown.target`, required by `sysinit-reactivation.target`, conflicts with `shutdown.target`, and has `RequiresMountsFor` on the key (`age.nix:350-366`).
- With userborn, users-phase secrets are added to `userborn.service`'s `restartTriggers` so a rotated password reaches `/etc/shadow` on switch (`age.nix:343-349`; `f7d1dbe45`: "Rotating a password changed age-decrypt-user-secrets but not userborn, so a switch left the old hash in /etc/shadow until the next reboot").
- Documented in `docs/src/guides/vars/age/age-backend.md:115-119`.

Effect on safix:

- None on the bridge; safix does not install clan's vars.
- safix's own installer already has the same ordering: `safix-install-secrets` is before `sysinit.target`, `shutdown.target` and `sysinit-reactivation.target`, after `local-fs.target`, required by `sysinit-reactivation.target`, conflicting with `shutdown.target` (`modules/consume/installer.nix:251-275`), and early entries must be root-only (`modules/consume/common.nix:178-184`, `:208-212`).
- safix's unit uses `WantsMountsFor`, not `RequiresMountsFor`, and states why (`installer.nix:93-102`).
- safix sets no `restartTriggers` on `userborn.service` (no match for `restartTriggers` under `modules/consume/`). Whether safix has the gap `f7d1dbe45` fixed is not established; see Candidates and Not established.

### age backend: each encrypted file enters the store on its own (PR #8269, `71ba75c49` and seven follow-ups)

Upstream:

- `age-store-path.nix` copies each `.age` file with `builtins.path` (`nixosModules/clanCore/vars/secret/age-store-path.nix:15-25`), replacing a string below the flake source.
- The reason (`71ba75c49`): "`clan.directory` defaults to `builtins.toString self` ... That string carries the whole flake source as context, so decrypt-age-secrets, the activation script and the system toplevel changed with every commit to the clan, whatever the commit touched."

Effect on safix:

- None on the bridge.
- safix's manifest carries each entry's `sopsFile`, built as `root + "/<file>"` (`modules/flake/safix/resolve.nix:2700-2702`), with `root = ./.` in the examples (`README.md:64-67`), and serialises it with `builtins.toJSON` (`modules/consume/common.nix:635-640`, `entryManifest` at `:147-161`).
  Whether that string carries the whole flake source as context in safix's case was not evaluated. See Not established.

### `clan secrets` refuses `.` and `..` as names (PR #8089, `1bfe5d818`)

Upstream: `secret_name_type` refuses `.`, `..` and any `/` (`clan_cli/secrets/types.py:21-23`), and `rename` now validates its new name (`clan_cli/secrets/secrets.py:545-549`); before, "`clan secrets remove ..` deletes every secret, key and group".

Effect on safix: none. safix never calls `clan secrets` with a secret name; its own names match `[a-z0-9][a-z0-9_-]*` (`modules/flake/safix/resolve.nix:188`).

### `ClanCmdError` carries a message (PR #8084, `df5f0049e`)

Upstream: `ClanCmdError.__init__` now passes a message, description and location to `ClanError` (`clan_lib/errors/__init__.py:181-187`); `__str__` is unchanged, and the CLI prints errors with `log.error(e)` (`clan_cli/cli.py:472-477`).

Effect on safix: none; the standard error safix carries verbatim and the three substrings it matches (`clan.rs:60`, `:67`, `:81`) come from `ClanError`s raised directly, not from `ClanCmdError`.

### Out of scope, listed for completeness

`clan machines update` keeps the flake revision (`32c758372`); `clan machines install` runs nixos-anywhere once (`c8b8b716d`); postgresql dumps are no longer world-readable (`37cb091c0`); monitoring Alloy config split; `boot.initrd.systemd.enable` removal; dm-dns; disk templates; ISO; CI and input bumps.

## Feature inventory

Secrets-related features as clan's current docs and code present them.
Outside this inventory and out of scope: inventory and services, networking, machine deployment and installation, disko templates, the GUI and the website.

### Vars generators

| Feature | Where in clan | safix |
|---|---|---|
| Generator with `script`, `runtimeInputs`, `files`, `dependencies`, `share` | `modules/clan/export-modules/generic-generator.nix:282-324`; `nixosModules/clanCore/vars/interface.nix:107-118` | Has it: `flake.safix.catalogue.<name>.generator.{script,runtimeInputs,dependencies,files,share}` (`docs/reference/declarations.md:253-323`). `share` is derived and read-only in safix (`:319-323`), authored in clan |
| `$in`, `$out`, `$prompts` directories | `generic-generator.nix:290-302` | Has it, with one stated difference: only declared dependencies appear under `$in` (`docs/guides/generators.md:104-113`; `crates/safix-core/src/inputs.rs:22-47`) |
| Sandbox for generator scripts, with `--no-sandbox` to disable | `clan_cli/vars/generate.py`, `--no-sandbox` "WARNING: potentially executing untrusted code" | Has the sandbox (`crates/safix-core/src/sandbox.rs:3-8`); no switch to disable it, by stated rule: "There is no flag that disables the sandbox." (`docs/guides/generators.md:263`) |
| `validation`: a value set whose hash change triggers regeneration | `generic-generator.nix:91-130` | Different mechanism: safix records a digest of the whole generator declaration and `safix check` reports a value minted under a different declaration (`docs/guides/generators.md:267-278`). safix's own `validation` is a fragment that judges a candidate value (`declarations.md:307-311`), unrelated to clan's |
| Prompt types `hidden`, `line`, `multiline`, `multiline-hidden` | `generic-generator.nix:261-277` | Has three of four: `hidden`, `line`, `multiline` (`modules/flake/safix/types.nix:42-46`; `declarations.md:277-281`). Lacks `multiline-hidden` |
| Prompt `persist`: store the answer as a secret file without a script | `generic-generator.nix:237-251` | Lacks it |
| `--fake-prompts` for tests | `clan_cli/vars/generate.py` | Lacks it |
| `--generator`, `--regenerate` | `clan_cli/vars/generate.py`; `clan_cli/vars/cli.py:179-214` | Has it: `safix generate [--regenerate] [<user>] [<name>]` (`docs/reference/cli/generating-and-rotating.md:11`, `:39`) |
| Shared vars, generated once and deployed to every declaring machine | `interface.nix:76-79`, `:89-100` | Has it: `catalogue.<name>.shared` (`declarations.md:223-227`) |
| Per-export vars (`PerExport`) | `clan_lib/vars/generate.py:388-416`; age backend says "PerExport vars are not implemented yet" (`age.py:597-599`) | Not applicable to the bridge: `get`/`set` cannot address them through a machine (`crates/safix-core/src/model.rs:963-971`) |
| Rotation | none found in clan; regeneration is manual | safix has more: `rotation`, `safix rotate --due` (`declarations.md:74-87`; `generating-and-rotating.md:72-74`) |

### Deployment of secret values

| Feature | Where in clan | safix |
|---|---|---|
| `neededFor` phases `partitioning`, `activation`, `users`, `services` | `generic-generator.nix:175-192`; age paths `age.nix:244-253` | Has `users` and `services` as `neededForUsers` (`declarations.md:205-209`). Lacks `partitioning` and `activation` |
| `owner`, `group`, `mode` per file | `generic-generator.nix:149-174` | Has it (`declarations.md:181-203`) |
| `restartUnits`; "WARNING: currently only sops-nix implements this option" | `generic-generator.nix:193-212` | Has it, plus `reloadUnits`, on its own installer (`declarations.md:211-221`) |
| `deploy = false` for inputs-only files | `interface.nix:81-88` | Different mechanism: a value reaches a machine only when the machine is in its audience |
| Secret backends `sops`, `age`, `password-store`, `custom` | `modules/clan/vars/settings-opts.nix:124-136` | Not applicable: safix's stated design is "safix keeps secrets encrypted in git with sops and age" (`README.md:3`). `pass` is a sync target in safix (`declarations.md:828-834`), not a backend |
| Public vars in the repository (`in_repo`) | `nixosModules/clanCore/vars/public/in_repo.nix` | Has it: plaintext outputs under `storage.plaintextOutputs` (`crates/safix-core/src/public.rs:8-21`) |
| `clan vars upload`: uploads the machine key (age, sops) or all secrets (password-store) | `clan_cli/vars/cli.py:219-240` | Different mechanism: `safix upload` seeds a machine's host identity once, and activation installs the rest (`docs/reference/cli.md:137-140`) |
| Darwin support for age vars | `age.nix:13-14` | Has it: `modules/consume/darwin.nix` |

### Keys, recipients and identities

| Feature | Where in clan | safix |
|---|---|---|
| age backend key indirection: a generated machine keypair encrypted to user recipients; secrets encrypted to machine keys | `docs/src/guides/vars/age/age-backend.md:21-28` | Different mechanism: a machine decrypts with a recipient derived from its SSH host key (`README.md:109`, `:131-134`, `:155`). Rotating a user re-encrypts every file that user is in, not one key per machine |
| Recipients from `vars.settings.recipients.hosts.<m>` or `.default` | `settings-opts.nix:215-241`; `age.py:212-250` | Different mechanism: recipients derive from declared audiences (`declarations.md:447-453`, `:573-577`) |
| External age store via `vars.settings.age.externalStore` and `CLAN_AGE_STORE_DIR` | `settings-opts.nix:243-262` | Not applicable as a feature; the bridge passes the variable through, documented at `docs/guides/syncing-password-managers.md:127-129` |
| Identity discovery `AGE_KEY`, `AGE_KEYFILE`, `~/.config/age/identities`, `<user config dir>/sops/age/keys.txt`, `~/.age/key.txt` | `age.py:252-300` | Different mechanism: `SOPS_AGE_KEY_FILE`, `SAFIX_AGE_KEY_FILE`, `$XDG_CONFIG_HOME/sops/age/keys.txt` (`docs/reference/environment.md:75`) |
| `clan vars keygen` writes `~/.config/sops/age/keys.txt` | `clan_cli/vars/cli.py:30-41` | Has it: `safix keygen` (`docs/reference/cli/people-and-identities.md:53`) |
| Age plugins by configuration: `secrets.age.plugins`, any `age-plugin-*` package or flake reference, put in the shell | `modules/clan/secrets.nix:13-27`; `clan_cli/secrets/sops.py:223-233` | Has YubiKey only: `safix enroll` and the packaged `age-plugin-yubikey` (`docs/guides/hardware-keys.md:20`, `:70-72`); `adduser` refuses other plugin recipient shapes (`crates/safix-core/src/adduser.rs:246-275`) |
| User key rotation: change recipients, then `clan vars fix` re-encrypts machine keys | `age-backend.md:266-281` | Has the equivalent: `safix fix` converges the recipient policy and ciphertext (`docs/reference/cli.md:42`) |
| sops users, groups and machines: `clan secrets users|groups|machines add|remove|add-key|add-secret ...` | `clan_cli/secrets/{users,groups,machines}.py` | Different mechanism: people, groups and machines are nix declarations, with `safix adduser` and `safix group` editing them (`docs/reference/cli.md:48-50`) |
| `clan secrets key generate|show|update` | `clan_cli/secrets/key.py:136-162` | Has generate and show as `safix keygen [--show]`; `update` corresponds to `safix fix` |
| `clan secrets import-sops` | `clan_cli/secrets/__init__.py:30` | Different mechanism: `safix import` (dotenv, JSON) and `safix migrate` plans (`docs/reference/cli/migration-and-installation.md`) |

### `clan vars` subcommands

| Subcommand | Where | safix |
|---|---|---|
| `get` | `clan_cli/vars/get.py:15-24` | Bridge calls it (`clan.rs:165-226`); own equivalent `safix get` |
| `set` | `clan_lib/vars/set.py:59-72` | Bridge calls it (`clan.rs:376-448`); own equivalent `safix set` |
| `list [<machine>]` | `clan_cli/vars/list.py:184-191` | Bridge calls the machine form (`clan.rs:469-498`); own equivalent `safix list` |
| `check [<machine>...] [--generator]` | `clan_cli/vars/check.py:12-48` | Bridge calls it (`clan.rs:305-330`); own equivalent `safix check` |
| `fix` | `clan_cli/vars/cli.py:64-78` | Not called; own equivalent `safix fix` |
| `cp <src> <dst> <var>` | `clan_cli/vars/cli.py:159-177` | Lacks it; the closest is widening an audience with `sharedWith` |
| `generate` | `clan_cli/vars/cli.py:179-216` | Not called; own equivalent `safix generate` |
| `upload` | `clan_cli/vars/cli.py:219-240` | Different mechanism, see above |
| `export <folder>`: all vars of all machines as unencrypted files | `clan_cli/vars/cli.py:243-260`; `clan_lib/vars/export_vars.py:27-40` | Not applicable by stated rule: "`export` is retired permanently" (`docs/reference/cli.md:130-132`) |
| `import <folder>` | `clan_cli/vars/cli.py:262-278` | Not applicable for the same reason; `safix import` reads dotenv or JSON |
| `keygen` | `clan_cli/vars/cli.py:30-41` | Has it as `safix keygen` |

No subcommand of `clan vars` deletes a single var (subparsers at `clan_cli/vars/cli.py:30-278`); the store's `delete` is called from regeneration (`clan_lib/vars/_types.py:289-295`) and `clan machines delete` removes a whole machine's stores (`clan_lib/machines/delete.py:74-75`).

### Facts-to-vars leftovers

No `facts` subcommand or option remains: `clan_cli/` has no `facts` directory, and `rg -i 'migrateFact|facts'` over the generator module, `nixosModules/clanCore/vars/*.nix` and `clan_lib/vars/*.py` finds nothing.
The remaining migrations move var directories (`clan_lib/vars/migrations/__init__.py:11-13`, zerotier only).
Not applicable to safix.

## Candidates for adoption

### Name the machine-less `clan vars list` in the shared-address refusal

- Gain: an operator resolving `safix::clan_address_unresolved` sees every shared var in one listing rather than one machine at a time.
- Cost: prose only, `crates/safix-core/src/error/prose.rs:1538-1553` and `docs/reference/refusals.md:242`; not breaking.
- Security: none; the listing prints no value (`clan_cli/vars/cli.py:86-90`).
- Recommendation: adopt, worded for clans at or after `4c92d4876`, since an older clan refuses the machine-less form.

### State in the sync guide that a prompting identity may prompt once per clan call

- Gain: an operator with a hardware or 1Password age identity knows why `safix sync clan` asks repeatedly.
- Cost: docs only, `docs/guides/syncing-password-managers.md:120-125`; not breaking. Reducing the number of prompts would mean batching mappings into one clan process, which clan's command does not offer.
- Security: none.
- Recommendation: needs the owner's decision, because the behaviour is inferred from code and was not run (see Not established).

### Restart userborn when an early value changes

- Gain: a rotated `neededForUsers` password reaches `/etc/shadow` on switch rather than at the next boot, if safix has the gap clan fixed.
- Cost: `modules/consume/installer.nix`, a few lines adding the early ciphertext files to `systemd.services.userborn.restartTriggers` under `useSystemdActivation`; not breaking.
- Security: shortens the window in which a rotated password is still accepted.
- Recommendation: needs the owner's decision after the VM check named in Not established; do not adopt blind.

### Copy each ciphertext file into the store on its own

- Gain: an unrelated commit to the consumer's flake no longer changes the manifest and the system closure, if safix has the problem clan fixed.
- Cost: `modules/flake/safix/resolve.nix` around `:2700` or `modules/consume/common.nix` around `:614-640`, wrapping each `sopsFile` in `builtins.path`; small; not breaking for consumers.
- Security: none on confidentiality; fewer spurious activations.
- Recommendation: needs the owner's decision after a two-commit evaluation (Not established).
- Correction (2026-12-24): established by evaluating a scratch copy of `examples/nixos` before and after adding an unrelated file; the manifest derivation is identical and its ciphertext source is its own store path, so safix does not have the problem and nothing was changed.

### `multiline-hidden` prompt type

- Gain: a pasted multi-line secret (a PEM key) is read without echo; a clan generator that declares it can be ported unchanged.
- Cost: `modules/flake/safix/types.nix:42-46`, `crates/safix-core/src/model.rs` `PromptKind`, `crates/safix-core/src/definition.rs:261`, `crates/safix/src/prompt.rs`, the declaration file schema, docs; small to medium; additive. The generator-record digest covers prompts (`docs/guides/generators.md:273`), so only entries that adopt the type change digest.
- Security: positive; avoids echoing a multi-line secret.
- Recommendation: adopt.
- Correction (2026-12-24): the change is not additive for `safix-core`. `PromptKind` (`crates/safix-core/src/model.rs:57-64`) is a public enum that is not `#[non_exhaustive]`, and `generate::Interaction::prompt` hands it to implementers, so a fourth variant breaks any downstream exhaustive match. That is a library break, which the versioning policy places in a minor release; it was not adopted in 0.6.1.

### Prompt `persist`

- Gain: one line instead of a script for a prompted secret.
- Cost: nix option and resolution in `modules/flake/safix/`; small; additive.
- Security: neutral.
- Recommendation: needs the owner's decision; safix's typed generators and `safix set` already cover "store what I type" without a generator.

### Generic age plugins

- Gain: PicoHSM, 1Password and other plugin identities, as clan allows through `secrets.age.plugins`.
- Cost: `adduser` recipient shapes (`crates/safix-core/src/adduser.rs:246-275`), plugin provisioning on `PATH` (`modules/flake/rust.nix:100-102`, `:316`), enrollment, docs; medium; additive.
- Security: each plugin is code run with the operator's identity; the set must be declared, not discovered.
- Recommendation: needs the owner's decision.

### `partitioning` and `activation` phases

- Gain: disk-encryption keys before disko, and values for other activation scripts.
- Cost: installer phases, manifest, `safix upload` interplay; large.
- Security: a partitioning key on an install medium is a new exposure.
- Recommendation: needs the owner's decision; safix's design delivers through activation once the host identity is seeded (`docs/reference/cli.md:137-140`).

### Machine key indirection

- Gain: rotating a person re-encrypts one key per machine instead of every file.
- Cost: a second key per machine, its custody and upload; large; breaking for every consumer.
- Security: a machine's private key would leave the operator's machine on every deploy, which clan's design accepts (`age-backend.md:25`).
- Recommendation: do not adopt; it contradicts safix's host-key decryption (`README.md:155`) and its single-upload rule (`docs/reference/cli.md:137-140`).

### `clan vars cp` equivalent

- Gain: copy a value to a replacement machine.
- Cost: small; additive.
- Security: neutral.
- Recommendation: do not adopt; in safix, giving a new machine an existing value is an audience change through `sharedWith`, which `safix fix` re-encrypts.

### `vars export`, `vars import`, `--no-sandbox`, `--fake-prompts`

- Recommendation: do not adopt `export` (stated rule, `docs/reference/cli.md:130`) or `--no-sandbox` (stated rule, `docs/guides/generators.md:263`); `import` of an `export` dump has no source safix would produce; `--fake-prompts` needs the owner's decision, since checks already drive prompts.

## Corrections owed in safix now

### `vars list` and `PerExport`

- safix: `crates/safix-core/src/clan.rs:35-38`: "it can never surface a var declared under a `PerExport` generator, on any machine: the selector `vars list` queries never reaches the disjoint flake-level attribute such a generator's definition lives under."
- clan: the machine-less form reaches it through `get_flake_generators` (`clan_lib/vars/list.py:57-58`) and prints a `Per-Export` block (`clan_cli/vars/list.py`, `render_clan_vars`).
- Fix: say `clan vars list <machine>`, which queries `get_machine_vars` (`clan_lib/vars/list.py:11-37`).

### The macOS `SOPS_AGE_KEY_FILE` line is said to serve clan

- safix: `crates/safix-core/src/keygen.rs:195-196` and `:225-229` ("Standalone sops and clan on macOS read a different default identity file ... export SOPS_AGE_KEY_FILE"), `docs/reference/environment.md:81-83`, `docs/reference/cli/people-and-identities.md:53`, and `CHANGELOG.md:353`.
- clan: the sops backend reads `SOPS_AGE_KEY_FILE` (`clan_cli/secrets/sops.py:117-120`), but the age backend, the default for new clans since the previous range, reads `AGE_KEY`, then `AGE_KEYFILE`, then `~/.config/age/identities`, `<user config dir>/sops/age/keys.txt` and `~/.age/key.txt`, and never `SOPS_AGE_KEY_FILE` (`clan_lib/vars/secret_modules/age.py:252-300`). Unchanged since `dbae21013`.
- On macOS without `XDG_CONFIG_HOME`, the file safix writes (`~/.config/sops/age/keys.txt`, `environment.md:75`) is in none of those age-backend locations, so the printed line does not make an age-backend clan find it.
- Fix: qualify "clan" as clan's sops backend, and for the age backend name `AGE_KEYFILE`. The CHANGELOG entry is the orchestrator's.

### `clan vars export` scope

- safix: `docs/reference/cli.md:131`: "clan's own `vars export` writes a machine's whole vars folder to plaintext on disk".
- clan: it writes every var of every machine, grouped `per-machine/`, `shared/`, `per-export/` (`clan_lib/vars/export_vars.py:27-51`; help "exports all vars (public and secret) for all machines to a folder as unencrypted files", `clan_cli/vars/cli.py:247-250`). Unchanged since `dbae21013`.
- Fix: "writes every var of the clan to plaintext on disk".

### "clan's own command removes it"

- safix: `crates/safix/src/render.rs:1350` ("If a person decides it is the former, clan's own command removes it.") and `crates/safix/src/usage.rs:184-185` ("a person does that, with clan's own command").
- clan: no `clan vars` subcommand deletes a var (`clan_cli/vars/cli.py:30-278`), and a lingering id comes from `get_machine_vars`, which lists what the machine's configuration declares (`clan_lib/vars/list.py:11-37`), so it leaves the listing only when the declaration is removed from clan's configuration.
- Fix: say the var leaves clan's listing when clan's configuration stops declaring it; name no command.

### The test stub's `vars list` is narrower than clan's

- safix: `crates/safix/tests/support/clan-stub.rs:170-195` lists only vars that hold a value in the stub's store; the header (`:36-38`) says clan "prints one line per var that machine's own configuration declares".
- clan: a declared var with no value is listed as `<id>: <not set>` (`clan_lib/vars/var.py:88`).
- Effect: the audit's lingering report (`crates/safix-core/src/audit.rs:917-951`) on a real clan also names declared-but-ungenerated vars; no test covers that. Not a parsing error, since only the id half is kept.
- Fix: none required; if wanted, a stub switch that declares a var without a value, as `SAFIX_CLAN_STUB_UNKNOWN` does for the opposite case.

### Unchanged claims, checked

- The `get`/`set` pipe contract: `clan_cli/vars/get.py:21-24`, `clan_lib/vars/set.py:62-70`; matches `clan.rs:11-23` and the stub header `:28-32`.
- "Couldn't find var": `clan_lib/vars/get.py:28`, `f"Couldn't find var: {var_id} for machine: {machine.name}"`; the stub writes the same form (`clan-stub.rs:154`).
- "has not been generated yet": `clan_cli/vars/get.py:19`; stub `:158`.
- "outdated invalidation hash": `clan_lib/vars/check.py:43` and `:134`, logged at info (`:150`); stub `:265-267`.
- `clan machines list` prints one sorted name per line (`clan_cli/machines/list.py:12-21`); stub `:236-257`.
- `clan secrets users add` refuses an existing user ("already exists in ... Use --force to overwrite.", `clan_cli/secrets/sops.py:634`); safix reaches `add-key` by outcome, not wording (`clan.rs:250-276`).
- Registering a card through `clan secrets users` grants no age-backend vars access: still true, recipients come only from `vars.settings.recipients` (`age.py:212-250`); stated at `docs/guides/hardware-keys.md:75-76`.
- `CLAN_AGE_STORE_DIR` and commits in the store repository (`docs/guides/syncing-password-managers.md:127-129`, `crates/safix-core/src/bridge.rs:15-26`, `:674-679`): `secrets_dir()` and `set_var`'s `commit_files` are not in the diff.
- Deployed path shape `/run/secrets/<rel_dir>/<file>` (`age.nix:244-253`), used by the fixtures at `modules/flake/checks/installer.nix:96`, `:929-937`: unchanged.
- The generator envelope and sandbox (`crates/safix-core/src/sandbox.rs:3-8`, `crates/safix-core/src/inputs.rs:3-6`, `docs/guides/generators.md:112`): `clan_lib/sandbox_exec/` and the generator module are not in the diff; `generate.py` changed only its caches (`:152-172`).
- `clan_lib/vars/generator.py:229-351` cited in `modules/flake/safix/bridge.nix:36`: `get_machine_generators` still starts at `:231`.

## Not established

- That an age plugin which prompts on the terminal (`age-plugin-yubikey` PIN or touch, `age-plugin-1p`) completes a `safix sync clan` run against a clan at `92018e8e5`. Inferred from `clan_lib/cmd/__init__.py:401` and safix spawning clan without a session change; no clan was run, because no real clan is in safix's checks (`CHANGELOG.md:735-740`) and the brief forbids a real-clan drill here.
- How many prompts a shared mapping costs with a prompting identity; it depends on how many candidate machines `Addressing` tries before one resolves and on the sidecar state, neither of which was run.
- Whether safix's early-value installation leaves a rotated `neededForUsers` password out of `/etc/shadow` until reboot under userborn. safix sets no `restartTriggers` on `userborn.service`; whether `sysinit-reactivation.target` restarts userborn for safix's change was not established, because safix's pinned nixpkgs (`flake.lock`, `0bb2eedc20e4`) could not be resolved to a store path within the time limit. Copies of nixpkgs in the local store show `userborn.service` with `restartTriggers = [ userbornConfigJson cfg.passwordFilesLocation ]`, which a stable path does not change. Settling it needs a NixOS VM switch test, which this survey does not run.
- Whether safix's manifest string for a `sopsFile` carries the whole consumer flake as context. Settling it needs `nix eval` of `system.build.safix-manifest.drvPath` at two consumer commits that differ only in an unrelated file; not run.
- Whether `fs` in clan's `config.stores` (`modules/clan/vars/settings-opts.nix:267-269`, `clan_lib.vars.secret_modules.fs`) is usable: no `fs.py` exists under `clan_lib/vars/secret_modules/`, and `secretStore`'s enum (`:124-136`) does not list it. Not relevant to safix beyond this note.
- Whether `clan vars check`'s status lines go to standard error under every logging configuration; established only for the default handler, as in the previous survey.
- The full option text of `clan_cli/vars/generate.py` beyond the flags listed; the file was read for flags only.
