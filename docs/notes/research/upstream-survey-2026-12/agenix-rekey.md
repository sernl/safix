---
title: "Upstream survey, 2026-12: agenix-rekey"
---

# agenix-rekey

This note surveys [agenix-rekey](https://github.com/oddlama/agenix-rekey) for safix at upstream `11b98ab` and safix at `0ace998` (2026-12-16, the 0.6.1 preparation tree).
Upstream paths are relative to `/home/sernl/ghq/github.com/oddlama/agenix-rekey` at `11b98ab`.
safix paths are relative to the safix repository root.
A claim marked [INFERENCE] was reasoned from code that was read but not run.

safix does not use agenix-rekey.
It competes with it, and its migration guide names agenix-rekey's master-encrypted sources as what a plan migrates (`docs/guides/migrating-from-sops-nix-and-agenix.md:123-130`).
safix took three ideas from it after the 2026-11 survey: the vim and nvim hardening strings (`crates/safix-core/src/edit/hardening.rs:21-28`), appending `age-plugin-yubikey` after the operator's `PATH` (`modules/flake/rust.nix:94-102,149`), and a staleness finding for derived values, done with stamps instead of mtimes (`crates/safix-core/src/check.rs:316`, `docs/guides/generators.md:237-240`).
The `safix view` picker shares the shape of agenix-rekey's fzf picker.

## Range surveyed

The 2026-11 survey was the first look at agenix-rekey, at `87e5d5f` with no earlier pin; it read `README.md`, the four apps, `nix/lib.nix`, `nix/output-derivation.nix`, `nix/select-nodes.nix` and part of `modules/agenix-rekey.nix` (`docs/notes/research/upstream-survey-2026-11.md:552-556`).
This note adds the whole module, `flake.nix`, `flake-module.nix`, `nix/package.nix` and `nix/target-name.nix`, so its feature inventory is the first full one.

| | Commit | Date | Note |
| --- | --- | --- | --- |
| Old | `87e5d5f` | 2026-10-09 | Merge of #161, plugin platform filter |
| New | `11b98ab` | 2026-12-22 | Merge of #169, `stat` from coreutils |

`git rev-list --count 87e5d5f..11b98ab` is 2: the merge `11b98ab` and `2a1741d`, authored 2026-07-27 and committed 2026-12-19.
There are no tags (`git tag` prints nothing).
The clone is shallow at seven boundary commits (`.git/shallow`), none inside this range.

Coverage.
Read in full at `11b98ab`: `README.md`, `modules/agenix-rekey.nix`, `apps/rekey.nix`, `apps/generate.nix`, `apps/edit-view.nix`, `apps/update-masterkeys.nix`, `nix/lib.nix`, `nix/output-derivation.nix`, `nix/package.nix`, `nix/select-nodes.nix`, `nix/target-name.nix`, `flake.nix` and `flake-module.nix`.
Both new commits were read with `git show`.
Not read: `tests/`, `examples/`, `.github/`.

## Changes upstream since the last survey

### 2a1741d, merged as 11b98ab: `agenix generate` uses coreutils `stat`

`apps/generate.nix:127` and `:132` change `stat -c %Y` to `${pkgs.coreutils}/bin/stat -c %Y`.
These two calls decide whether a generated secret is regenerated: when any dependency's mtime is newer than the secret's, or the secret is missing (`apps/generate.nix:120-135`).
Before the fix, on macOS with the system `stat` first on `PATH`, `stat -c` fails and the fallbacks `echo 1` for a dependency and `echo 0` for the secret apply, so `1 -gt 0` holds and every existing generated secret was regenerated on each run, overwriting its value [INFERENCE: BSD `stat` rejecting `-c` was not checked on a Mac; the arithmetic is from the script].
The dependency array always holds the literal `1` (`apps/generate.nix:122-123`), so this applied to secrets without dependencies too.

Effect on safix: none.
safix never runs agenix-rekey, and its own staleness rule compares stamp records, not file times (`docs/guides/generators.md:240`).
The commit is a second instance of what the 2026-11 survey said against mtimes, which safix rejected for that reason (`openspec/changes/archive/2026-11-04-check-derived-staleness-and-ssh-roster/design.md:63`).

### Earlier findings, re-checked against safix now

- The plugin on the packaged command's `PATH`: done (`modules/flake/rust.nix:94-102,149`, `docs/reference/environment.md:146-147`).
- Editor hardening: done, with `-n` added for nvim (`crates/safix-core/src/edit/hardening.rs:21-28`, `docs/reference/cli/writing-values.md:185-190`).
- Derived values gone stale: done (`crates/safix-core/src/check.rs:316,1693-1750`).
- Raw age rewritten on every `fix --yes`: done with an audience record (`docs/concepts/storage-layout.md:83-85`, `docs/reference/cli/drift-and-convergence.md:105-109`).
  Upstream's `update-masterkeys` still compares the sha512 of randomised output and so never skips (`apps/update-masterkeys.nix:34-47`).
- The preview default: the reason safix's preview is on by default is recorded (`openspec/changes/archive/2026-09-15-add-view-picker/design.md:179-181`).
- FIDO2: excluded and documented (`docs/guides/hardware-keys.md:73`).
- The migration guide's agenix-rekey subsection: added (`docs/guides/migrating-from-sops-nix-and-agenix.md:123-130`); one sentence in it is now imprecise, see Corrections.

## Feature inventory

### Master identities

`age.rekey.masterIdentities` lists identity files tried in order, each a path or `{ identity, pubkey }` (`modules/agenix-rekey.nix:684-768`).
Supported forms, per the docs: a split YubiKey identity ending in `.pub`, a FIDO2 identity from `age-plugin-fido2-hmac`, an absolute path outside the store, or an identity encrypted with a passphrase and ending in `.age` (`README.md:978-983`, `README.md:324-333`); TPM is named as a master key type (`README.md:11`).
Store paths not ending in `.age`, `.pub` or `.hmac` draw a warning that the identity is now world-readable (`modules/agenix-rekey.nix:235-254`).
The public key is read from a `Recipient: age1yubikey1…` or `public key: age1…` comment when not given, so encryption needs no unlock (`nix/lib.nix:91-151`).
safix: different mechanism.
One identity file per person, which may hold software identities and card stubs (`docs/reference/environment.md:71-76`, `docs/guides/hardware-keys.md:66-68`); cards are enrolled by `safix enroll` as recovery recipients (`docs/reference/cli/people-and-identities.md:178-244`).
safix encrypts to declared recipients and never derives a recipient from an identity file (`crates/safix-core/src/ciphertext.rs:1110-1116`), but each write decrypts the result to verify it, so a write still needs an identity that opens the file (`crates/safix-core/src/set.rs:404-420`).
A passphrase-encrypted age identity: safix lacks it for SOPS formats; `rg` over getsops/sops `age/keysource.go` at `104b8cd` finds passphrase handling only for SSH keys (`:599`); the `age` command safix uses for raw age does accept an encrypted identity file (FiloSottile/age `cmd/age/encrypted_keys.go:53`) [INFERENCE that it would prompt under safix].
FIDO2, TPM and Secure Enclave: not enrolled; FIDO2 excluded in `docs/guides/hardware-keys.md:73`.
`safix adduser` refuses only the `age1yubikey1` prefix as a hardware recipient (`crates/safix-core/src/adduser.rs:40,252-257`); another plugin recipient such as `age1fido2-hmac1…` fails the X25519 shape test and is refused as `safix::bad_recipient`, whose text says it is not a well-formed age recipient (`crates/safix-core/src/adduser.rs:270-283`, `docs/reference/refusals.md:185`).

`AGENIX_REKEY_PRIMARY_IDENTITY` puts one identity first, and `AGENIX_REKEY_PRIMARY_IDENTITY_ONLY=true` uses it alone (`nix/lib.nix:153-190`, `README.md:1054-1070`).
safix: lacks it; nothing in `docs/reference/environment.md:71-112` selects among the identities inside the chosen file.

On a failed decryption `agenix rekey` asks retry, abort, use a dummy value, or use dummies from now on (`apps/rekey.nix:373-420`).
safix: lacks it; a failed decryption is a refusal.

`extraDecryptionArgs` (a list) is appended to master decryptions, which lets a plugin with a default identity run as `-j <plugin>` with `masterIdentities = [ ]` (`flake.nix:93-94`, `README.md:591-626`, `nix/lib.nix:179-190`).
safix: lacks it; raw age decryption passes `-i` per identity only (`crates/safix-core/src/ciphertext.rs:287-299`).

`agePackage` selects rage (default) or age (`flake.nix:88-92`, `README.md:578-589`).
safix: has the equivalent, `SAFIX_AGE` and `SAFIX_SOPS` (`docs/reference/environment.md:120-124`).

`age.rekey.agePlugins` defaults to `[ age-plugin-yubikey ]` and is appended after the user's `PATH`, filtered to the running platform (`modules/agenix-rekey.nix:787-796`, `nix/lib.nix:30-35,48`).
safix: has it, for the yubikey plugin in the packaged command and for any plugin in the installer (`modules/flake/rust.nix:94-102,149`, `docs/reference/profile-options.md:395-399`).

### Recipients beyond the master identities

`age.rekey.extraEncryptionPubkeys` adds recipients to every master-encrypted file, for a backup identity not used to decrypt (`modules/agenix-rekey.nix:769-786`).
safix: has it, as `recoveryRecipients` per person and `escrowedTo` for an organization's custody key (`docs/reference/declarations.md:461-485`, `docs/concepts/custody.md:60-76`).

### Host keys and rekeying

`age.rekey.hostPubkey` is each host's recipient; its default is a dummy key with no known private key (`modules/agenix-rekey.nix:41-42,660-683`).
Each `rekeyFile` is encrypted to the master identities only, and `agenix rekey` decrypts it and re-encrypts it to each host that uses it (`README.md:15-19`, `apps/rekey.nix:304-332`).
safix: not applicable.
safix encrypts each value once, to its audience, which includes the machines granted it (`docs/concepts/model.md:16-18,27-33`); there is no master copy and no per-host copy.

`storageMode = "local"` writes each host's rekeyed files into the repository under `localStorageDir`, named `<first 32 hex of sha256(sha256(hostPubkey) + sha256(file))>-<name>.age`, and deletes orphans there (`modules/agenix-rekey.nix:81-110`, `apps/rekey.nix:156-232`).
`storageMode = "derivation"` writes them to `cacheDir` (default `/tmp/agenix-rekey."$UID"`) and builds a store path with `--extra-sandbox-paths`, which must be allowed as a global extra sandbox path (`modules/agenix-rekey.nix:607-630`, `apps/rekey.nix:92-155,430-442`, `README.md:303-312`).
The derivation needs the same nixpkgs as the hosts to predict its path (`README.md:70-73,90-92`), and `forceRekeyOnSystem` and `requiredSystemFeatures` pin where it builds (`modules/agenix-rekey.nix:559-577,632-659`).
The README says the default is `local` (`README.md:803-808`); the code's default aborts evaluation with a message asking the user to choose (`modules/agenix-rekey.nix:501-530`).
safix: not applicable, for the reason above.
The property derivation mode buys, that a leaked host key does not open rekeyed files in git history (`README.md:17-19,836-837`), safix does not have: a file shared with a machine is committed under an audience directory naming it (`docs/concepts/model.md:30-33`), and safix states that someone holding an audience identity reads it (`README.md:288-291`).

A host with secrets and the dummy key gets placeholder secrets that fail at activation, with a warning, so a new host can be deployed before its key is known (`modules/agenix-rekey.nix:69-79,255-261`, `apps/rekey.nix:83-89`).
safix: different mechanism.
A grant to a machine with no recipient is refused (`modules/flake/safix/types.nix:720-722`); `safix upload` seeds a host key the operator holds before first activation (`docs/reference/cli/people-and-identities.md:316-338`).

The build fails, naming the file, when a rekeyed file is missing (`modules/agenix-rekey.nix:102-108`, `nix/output-derivation.nix:69-83`).
safix: not applicable; no derived ciphertext exists to be missing.

`agenix rekey` options: `-a` to `git add`, `-d` for dummy values everywhere (for CI), `-f` to force, `--show-out-paths`, `--show-drv-paths` (`apps/rekey.nix:254-274`).
safix: the CI case is covered differently; a host build carries ciphertext and validates it without decrypting (`docs/reference/profile-options.md:344-348`), and `safix check` decrypts nothing (`docs/guides/ci.md:107-109`).
safix commits its own writes, so there is no `-a` (`README.md:148`).

### Editing and viewing

`agenix edit [FILE]` decrypts with the master identities, opens `$EDITOR` with hardening for vim and nvim, skips writing an unchanged buffer, and with no file offers an fzf list of every `rekeyFile` across hosts (`apps/edit-view.nix:90-171`).
`-i INFILE` encrypts a file and refuses to overwrite an existing secret; `-f` writes even when unchanged; `-p` turns on the preview (`apps/edit-view.nix:29-38,68-78,135`).
safix: has it, as `safix edit` (`docs/reference/cli/writing-values.md:170-201`); piped `safix set` covers `-i` (`docs/reference/cli/writing-values.md:69-71`).
safix's list is per person, not across hosts (`docs/reference/cli/writing-values.md:199`).
No equivalent of `-f` was found in the `edit` synopsis (`docs/reference/cli/writing-values.md:173`).

`agenix view` prints a secret, and with no file shows the fzf list with the preview on, because the wrapper passes `--preview` for `view` (`nix/package.nix:102-104`).
safix: has it, as `safix view`, preview on by default, drawn in an alternate screen region (`docs/reference/cli/reading-values.md:52-84`).

`agenix update-masterkeys` re-encrypts every `rekeyFile` to the current master identities (`apps/update-masterkeys.nix:22-52`).
safix: has it, as editing a recipient followed by `safix fix` (`docs/reference/refusals.md:187`, `docs/reference/cli/drift-and-convergence.md:83-109`).

### Generators

Built-ins: `alnum` (48 characters, pwgen), `base64` (32 random bytes), `hex` (24 random bytes), `passphrase` (6 words, xkcdpass), `dhparams` (4096-bit), `ssh-ed25519` (`modules/agenix-rekey.nix:800-814`).
safix: has typed generators for password, passphrase, hex, base64, SSH keys and more; it has no `dhparams` type, which a script generator can produce (`docs/reference/declarations.md:349-398`).

Custom generators are a name in `age.generators` or a function returning a bash script that prints the value; the script gets `name`, `secret`, `lib`, `pkgs`, `file`, `deps` and `decrypt`, runs "outside of any sandbox" as the invoking user, and may write files beside the secret (`modules/agenix-rekey.nix:140-182`, `README.md:366-413`).
safix: different mechanism.
Scripts run in bubblewrap or `sandbox-exec` with no network unless declared and write declared outputs only; extra outputs, including public ones, are declared under `files` (`docs/reference/cli/generating-and-rotating.md:22-31`, `docs/reference/declarations.md:253-305`).

`generator.dependencies` may name secrets of other hosts; dependencies run first and regenerate when newer, by mtime (`modules/agenix-rekey.nix:114-138`, `apps/generate.nix:118-172`).
safix: has dependencies within one person only (`docs/guides/generators.md:162-163`), with transitive regeneration on `--regenerate` and a stamp-based staleness finding (`docs/reference/cli/generating-and-rotating.md:19-21`, `docs/guides/generators.md:237-240`).
Cross-host dependencies are not applicable: safix refuses reading another person's secret because the operator's machine holds no identity for it (`docs/guides/generators.md:162-163`).

`settings` passes an attrset to the generator (`modules/agenix-rekey.nix:408-424`).
safix: different; typed generators take checked `options`, and a script generator is its own string (`docs/reference/declarations.md:333-339`).

`generator.tags` with `agenix generate -t` selects by tag; `-f` forces; `-a` adds to git; positional paths select secrets (`modules/agenix-rekey.nix:196-204`, `apps/generate.nix:184-243`).
safix: has selection by person and name and `--regenerate` (`docs/reference/cli/generating-and-rotating.md:10-21`); lacks tags.

`generatedSecretsDir` and `rekey.secretsDir` default `rekeyFile` paths, and `agenix generate` deletes `.age` files in `generatedSecretsDir` that no secret names (`modules/agenix-rekey.nix:375-384,480-499`, `apps/generate.nix:261-288`).
safix: computes paths itself (`docs/concepts/model.md:27-33`) and reports unplaced files without deleting them (`docs/concepts/storage-layout.md:93-94`).

`intermediary = true` keeps a secret off the host: it is not rekeyed for the host and a dummy file is installed in its place (`modules/agenix-rekey.nix:360-371,426-440`, `apps/rekey.nix:80`).
safix: different mechanism.
An input held privately by a person and a derived entry shared with the machine give the host the derived value only (`docs/guides/generators.md:144-163`, `README.md:85-86`); I did not find a safix example that combines the two.

### Integration

`configure { userFlake, nixosConfigurations, darwinConfigurations, homeConfigurations, collectHomeManagerConfigurations, … }` builds the apps per system (`flake.nix:74-127`); host names are prefixed `nixos:` and `darwin:`, and Home Manager configurations inside hosts are collected as `host-<host>-user-<user>` (`nix/select-nodes.nix:42-59`).
The same module is exported as `nixosModules`, `darwinModules` and `homeManagerModules` (`flake.nix:60-72`), naming a target by `networking.hostName` or `home.username` (`nix/target-name.nix:1-5`).
The flake-parts module exposes `perSystem.agenix-rekey.*` options and the `agenix` package (`flake-module.nix:82-155`).
The `agenix` wrapper finds the flake root, then runs `nix run .#agenix-rekey.<system>.<app>`, with `--show-trace` and `--extra-flake-params` (for example `?submodules=1`) (`nix/package.nix:24-28,32-44,81-89,121-123`).
safix: has modules for NixOS, nix-darwin and home-manager and a flake-parts module (`README.md:46-284`); it reads `flake.safix.lib` from the flake (`README.md:63-66`).

## What an agenix-rekey user would miss moving to safix

Each item was checked on both sides as cited.

1. A passphrase-encrypted master identity for SOPS-format files (`README.md:982-983`; see Master identities for the sops side).
2. Several hardware keys used interchangeably with a skip prompt, and `AGENIX_REKEY_PRIMARY_IDENTITY` to pick one (`README.md:985-986,1054-1070`); safix has no selection among the identities in its file (`docs/reference/environment.md:71-112`).
3. FIDO2, TPM or any plugin with a default identity as the master key (`README.md:324-333,591-626`); `safix enroll` handles YubiKey PIV only and excludes FIDO2 (`docs/guides/hardware-keys.md:73`), and `safix adduser` reports a non-YubiKey plugin recipient as malformed (`crates/safix-core/src/adduser.rs:252-283`).
4. Deploying a host before its key is known (`modules/agenix-rekey.nix:255-261`); safix refuses a grant to a machine without a recipient (`modules/flake/safix/types.nix:720-722`).
5. Keeping host-encrypted copies out of git (derivation mode, `README.md:820-827`); safix commits every audience's file, machines included (`docs/concepts/model.md:30-33`).
6. Generator dependencies across hosts (`README.md:433-442`); safix allows dependencies within one person (`docs/guides/generators.md:162-163`).
7. Unsandboxed generator scripts with network access that write any file (`modules/agenix-rekey.nix:168-180`); under safix such a script declares `network = true` and each output, and runs sandboxed (`docs/reference/cli/generating-and-rotating.md:22-31`).
8. Tags on generators and `generate -t` (`apps/generate.nix:229-243`).
9. A `dhparams` built-in (`modules/agenix-rekey.nix:805`).
10. Automatic deletion of orphaned generated files (`apps/generate.nix:261-288`).
11. Editing or viewing secrets of every host from one list (`apps/edit-view.nix:90-112`, `nix/lib.nix:68-71`); safix lists one person's entries (`docs/reference/cli/reading-values.md:61`).
12. `edit -f` to rewrite an unchanged buffer (`apps/edit-view.nix:34-35,164`).
13. A migration path that reads their configuration: `safix migrate` takes a hand-written plan whose sources are the `rekeyFile`s (`docs/guides/migrating-from-sops-nix-and-agenix.md:10-11,123-130`).

## Candidates for adoption

1. A clearer refusal for non-YubiKey plugin recipients.
   A user who passes `age1fido2-hmac1…`, `age1tpm1…` or `age1se1…` to `safix adduser` is told the recipient is malformed when it is a hardware recipient.
   Cost: recognise any `age1<plugin>1` recipient in `refuse_bad_recipient` (`crates/safix-core/src/adduser.rs:252-284`) and refuse it as `safix::hardware_recipient`; a few lines and a test; not breaking.
   Security: none; both paths refuse.
   Recommendation: adopt.
2. Choosing the primary identity.
   A card-only operator with several cards avoids failed attempts against absent cards.
   Cost: an environment variable that reorders `-i` arguments for raw age and the identity file for sops; small for raw age, larger for sops, which reads one file.
   Recommendation: needs the owner's decision; no safix user has asked for it in the material read.
3. Implicit plugin identities (`-j`).
   Cost: a setting passed to `age` for raw age only; sops has no equivalent in the code read.
   Recommendation: do not adopt; it would work for one of safix's two formats.
4. FIDO2, TPM and Secure Enclave as recovery identities.
   Recommendation: needs the owner's decision; FIDO2 is excluded on record (`docs/guides/hardware-keys.md:73`), and TPM and Secure Enclave are unmentioned, so the hardware keys guide should say whether a hand-added plugin recipient in `recoveryRecipients` is supported.
5. Generator tags.
   Recommendation: do not adopt; selection by name and person covers the stated use.
6. Placeholder deployment for unknown hosts.
   Recommendation: do not adopt; safix's refusal and `upload` are stricter.
7. Per-host rekeying and storage modes.
   Not applicable: safix's audience is the encryption set (`docs/concepts/model.md:16-18`).
8. Automatic orphan deletion.
   Recommendation: do not adopt; safix reports files it did not place (`docs/concepts/storage-layout.md:93-94`).

## Corrections owed in safix now

- `docs/guides/migrating-from-sops-nix-and-agenix.md:125` says agenix-rekey keeps "per-host files under `rekeyed/`".
  The directory is whatever `age.rekey.localStorageDir` names, `secrets/rekeyed/<host>` only in the README's example (`README.md:254`, `modules/agenix-rekey.nix:579-589`), and only in `storageMode = "local"`; in `derivation` mode the per-host files live in `cacheDir` and the store (`nix/output-derivation.nix:37-43`, `modules/agenix-rekey.nix:607-630`).
  The guide's conclusion, migrate the `rekeyFile`s and not the per-host files, stands.
- `docs/guides/migrating-from-sops-nix-and-agenix.md:129` names a YubiKey identity file as a source identity.
  agenix-rekey also uses FIDO2 identity files and passphrase-encrypted `.age` identities (`README.md:324-333,982-983`); the guide does not say whether either works as `sourceIdentities.ageKeyFile`.
- `docs/notes/research/upstream-survey-2026-11.md:629` says upstream's fzf preview is off by default and `-p` turns it on.
  That is true of `agenix edit`; `agenix view` always previews, because the wrapper passes `--preview` (`nix/package.nix:102-104`).
  This is a research record, so the correction belongs in a note rather than an edit.

## Not established

- Whether BSD `stat` on macOS rejects `-c`, which the reading of `2a1741d` above depends on; not run on a Mac.
- Whether `safix migrate` can decrypt a raw age source with a passphrase-encrypted identity or a FIDO2 identity file, and whether it gives `age` a terminal to prompt on; not tested.
- Whether a hand-written plugin recipient other than YubiKey in `recoveryRecipients` passes safix's evaluation and `fix`; the nix type is a plain string (`modules/flake/safix/types.nix:679`), and nothing further was traced.
- Whether safix reads a flake that needs `?submodules=1`, which agenix-rekey's wrapper supports; not checked.
- The tests under `tests/` and the examples under `examples/` were not read, so behaviour described only there is not covered.
