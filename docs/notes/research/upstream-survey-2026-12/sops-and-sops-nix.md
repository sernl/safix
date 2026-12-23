---
title: "sops, sops-nix and age surveyed for safix, 2026-12-24"
---

# sops, sops-nix and age surveyed for safix

Every statement below rests on a file and line or a commit read on 2026-12-24 in the read-only copies under `~/ghq` or in the safix working tree.
Upstream anchors are at the new commit named for each project; safix anchors are at the working tree of that day.
What could not be read is listed under "Not established".

## Range surveyed

### sops

- Old: `cbb1216640c95c11f55a7e091ffa2748a319d4d8` (2026-11-03, merge of #2339), the end point recorded in `docs/notes/research/upstream-survey-2026-11.md:13` and `:324`.
- New: `104b8cd46199cd81c7e80a0c58a62bd0a4cfa662` (2026-12-23, merge of #2406), branch `main`.
- Latest release tag: `v3.13.3` (`git tag --sort=-creatordate | head` lists `v3.13.3` first); no tag was cut in the range, and `CHANGELOG.md:3` still opens with `## 3.13.3`.
- Count: 42 first-parent merges and 113 commits on the ancestry path (`git rev-list --count --first-parent` and `--ancestry-path cbb121664..HEAD`).
- The figure of 2804 commits comes from the clone's shallow boundary: `.git/shallow` names `0b338fd31` (2026-08-03), and `cbb121664` itself has only 46 reachable commits in the clone, so a plain `rev-list cbb121664..HEAD` counts history the clone grafted away.
  The same boundary makes `rev-list v3.13.3..HEAD` (177) unreliable, because `v3.13.3` (2026-07-23) lies below it.
- Coverage: read in full the range diffs of `cmd/sops/main.go`, `config/config.go`, `age/keysource.go`, `cmd/sops/common/common.go`, `sops.go`, `decrypt/decrypt.go`, `cmd/sops/{decrypt,encrypt,set}.go`, `cmd/sops/subcommand/updatekeys/updatekeys.go`, `aes/cipher.go`, `stores/yaml/store.go`, `stores/dotenv/store.go`, `cmd/sops/subcommand/exec/exec_unix.go`, `internal/allowlist.go` (new file, whole), the allowlist hunks of `azkv/keysource.go` and `hcvault/keysource.go`, the first 80 lines of the `stores/ini/store.go` diff, the `go.mod` lines for age, crypto and Go, and `CHANGELOG.md`.
  Sampled by commit message only: `keyservice/server.go`, `cmd/sops/{edit,rotate,unset}.go`, `cmd/sops/subcommand/publish/publish.go`, `publish/s3.go`, `kms` and `pgp` tests, CI workflows.
  Test files were not read.

### sops-nix

- Old: `b18e01ce148eb3efff5de2f2d3181ca53b2b2a54` (2026-11-02), the end point in `upstream-survey-2026-11.md:12`.
- New: `031cadb3ecf121a36c6808fd920bc7475e4215e7` (2026-12-08).
- 16 commits; no tags in the clone.
  The clone is shallow (`.git/shallow` lists three boundary commits), which does not affect this range: `git log b18e01c..HEAD` lists all 16.
- Coverage: read in full the range diffs of `pkgs/sops-install-secrets/main.go`, `modules/sops/{with-environment,generate-age-key,manifest-for,finix}.nix`, `modules/sops/secrets-for-users/default.nix`, `modules/home-manager/sops.nix`, `README.md`; read at the new commit `modules/sops/default.nix` (whole), `modules/sops/common.nix:36-470`, the option lines of `modules/sops/templates/default.nix`, `modules/home-manager/sops.nix` and `modules/nix-darwin/default.nix`, and `main.go:1000-1110`.
  Sampled: `checks/finix.nix:1-30`; `checks/nixos-test.nix`, `main_test.go` and the dependency bumps were not read.

### age

- Old: `b74dce4cdbe35b5e5f66c06d9612b72f89028758` (2026-08-29) = `v1.3.2`.
- New: `27282b6f4feedd127d810e21e119d1ca61fcbadb` (2026-12-01); `v1.4.0` is commit `611166e`, and the two commits after it regenerate man pages and add `.gitattributes` handling.
- 20 commits.
  The clone is shallow at `b74dce4`, which is the old end point.
- Coverage: read in full the range diffs of `cmd/age-keygen/keygen.go`, `cmd/age/{age,parse,tui}.go`, `cmd/age/pqc.go` (new file, whole), `doc/age.1.ronn`, `doc/age-keygen.1.ronn`, `doc/age-plugin-batchpass.1.ronn`, `README.md`, `tag/tag.go`, `parse.go`, `armor/armor.go`, `internal/format/format.go`; read `age.go:92-218` at the new commit.
  Sampled by commit message only: `internal/inspect`, `internal/stream`, `plugin/client.go`, `plugin/encode.go`, `x25519.go`, `scrypt.go`.
  age has no changelog file; the release notes on GitHub were not fetched.

## Changes upstream since the last survey

### sops: what safix parses, calls or claims

safix runs sops as a subprocess and matches on two things only: the substring `no matching creation rules found` in standard error (`crates/safix-core/src/sops/mod.rs:32`, used at `:257-258`) and exit status 128 for "no identity opens the data key" (`crates/safix-core/src/ciphertext.rs:391`, used at `:418-420`).
It never reads other sops standard error (`ciphertext.rs:318`, `:395-396`).
`rg` over `crates` and `modules` finds no other sops wording (`metadata not found`, `MAC mismatch`, `already up to date` and similar return nothing).

The invocations, each confirmed against `cmd/sops/main.go` at the new commit:

| safix | sops call | Upstream status |
|---|---|---|
| `sops/mod.rs:143-147` | `decrypt --output-type json FILE` | unchanged flags |
| `sops/mod.rs:218-230` | `[--config X] encrypt --filename-override R --input-type json --output-type yaml /dev/stdin` | unchanged flags |
| `sops/mod.rs:302-313` | `[--config X] updatekeys --input-type F [--yes] FILE` | new opt-in flag only |
| `ciphertext.rs:477-488` | `decrypt --input-type F --output-type F -- FILE` | unchanged flags |
| `ciphertext.rs:1070-1076` | `set --value-stdin --idempotent --input-type F --output-type F FILE INDEX` | unchanged flags |
| `ciphertext.rs:1133-1154` | top-level `--encrypt --config /dev/null --input-type --output-type --age --pgp --encrypted-regex .* /dev/stdin` | unchanged flags |

Changes, in order of relevance to safix:

1. #2330 (`bda6c29f3`, `4f50a485c`): the creation-rule error became `error loading config: no matching creation rules found for file %q` (`config/config.go:602`).
   safix's substring still matches, because the new text extends the old one.
   No change needed.
2. #2255 (`2bd35bbc3`, `d27472257`): every subcommand now warns `--X is ignored when specified before the Y subcommand. Note that this will become an error in a future version.` when a global flag shadows a flag the subcommand itself defines (`cmd/sops/main.go:77-87`).
   safix passes `--config` before `encrypt` and `updatekeys` (`sops/mod.rs:219-220`, `:303-304`); neither subcommand defines a `config` flag (flag list `main.go:755-770` and `:960-1056`), so the warning does not fire.
   The announced error affects only shadowed flags, so it does not reach safix's calls either.
3. #2399 (`ce042ddf3`): `decrypt`, `encrypt`, `rotate`, `edit`, `set` and `unset` read `--verbose` from the global flag only.
   safix passes no `--verbose` (`rg '"--verbose"'` finds none for sops).
4. #2386 (`73f6447a8`): new `--accept-unencrypted-comments` on decrypt, exec-*, publish, edit, set, unset, rotate and the legacy top-level mode, default true (`main.go:106-111`); with false, an unencrypted comment is an error (`sops.go:653-655`).
   safix never writes comment regexes and declines the in-place path for files that carry them (`sops/document.rs:324-334`).
   Default unchanged; no effect.
5. #2296 (`2cc57cc9a`, `169e88aef`): `updatekeys --ensure-config-order` (`main.go:763-766`) also rewrites a file whose recipient order within a key type differs from the creation rule (`common/common.go:458-498`, `updatekeys.go:63-69`).
   Opt-in; safix's `updatekeys` call is unaffected.
6. #2266 (`da8505407`): sops accepts tagged age recipients `age1tag1…` and `age1tagpq1…` (`age/keysource.go:504-510`), and `go.mod` moves `filippo.io/age` v1.3.1 → v1.4.0.
   safix refuses both shapes when declaring a recipient: `refuse_bad_recipient` admits `age1pq1` plus 1952 characters, SSH keys, `age1` plus 58 characters, or `pgp:` (`crates/safix-core/src/adduser.rs:252-284`).
   See the candidates section.
7. #2385 (`abfe8e8d1`, `6c72554ee`): new `SOPS_AZKV_ALLOWLIST`, default `all`, "should eventually be changed to `none`" (`azkv/keysource.go:30-38`), checked before any Azure Key Vault call (`:327-339`); the HC Vault allowlist moved to `internal/allowlist.go` with the same `all`/`none`/list grammar (`internal/allowlist.go:36-63`).
   safix sets `SOPS_HC_VAULT_ALLOWLIST=none` unless the operator set it (`ciphertext.rs:154-160`, called from `sops/mod.rs:326` and `ciphertext.rs:284`), which still parses as "allow nothing" under the moved code.
   safix does not set `SOPS_AZKV_ALLOWLIST`; `docs/reference/environment.md:217` covers only the Vault variable.
   See the candidates section.
8. #2329 (`abdc542d2`, `1df6f77d9`): a load failure gains `(is the file a SOPS-encrypted file in the expected format?)` (`common/common.go:161-163`), and `MetadataNotFound` reads `sops metadata not found: the file does not appear to be encrypted with SOPS` (`sops.go:78`).
   safix inherits that stream on one path (`sops/mod.rs:150`) and discards it elsewhere; it matches neither string.
9. #2405 (`e2a6ae03a`): `set` keeps an integer JSON value an integer (`main.go:2640-2646`).
   safix writes a JSON string (`crates/safix-core/src/secret.rs:248-256`, `:263-269`) or a byte envelope object, never a bare number, so the top-level float branch is not reached.
10. #2338 (`803555bb1`): encrypt and set refuse a tree in which any YAML document, not only the first, carries a `sops` key (`cmd/sops/encrypt.go:73-77`).
    safix encrypts one document.
11. #2406 (`d3f78b142`): the YAML store writes a multi-line string whose first line starts with a tab double-quoted, because the YAML library could not read the block scalar back (`stores/yaml/store.go:217-233`).
    A safix value that starts with a tab and spans lines, written through sops to a YAML file, now round-trips in the next sops release; under 3.13.3 such a value is the case this fixes.
    [INFERENCE] safix verifies every write by reading it back (`set.rs:413-420`), so under 3.13.3 such a write would be refused rather than published wrong; I did not run it.
12. Store fixes that reach formats safix writes: dotenv strips a trailing `\r` (#2293, `stores/dotenv/store.go:51`); INI keeps keys with empty values, repeated keys and comment lines (#2388, #2315, #2354, #2378, `stores/ini/store.go:29-35`, `:51-74`, `:83-98`).
    safix's INI and dotenv values pass `check_text_document` before sops sees them (`ciphertext.rs:1047-1055`); I did not check whether any value it accepts depended on the old behaviour.
13. Tree-path fixes for `set`, `unset` and `--extract`: indexes into lists skip comments (#2344, `sops.go:202-216`), malformed paths error instead of panicking (#2345, `main.go:2470-2488`), and `--extract` errors on a type mismatch (#2403, `sops.go:329-363`).
    safix's index is built from a public map walk (`sops/document.rs:347-360`) and it never uses `--extract`.
14. Age identity handling: identity sources load in a fixed order, `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD`, then the default file (#2307, `age/keysource.go:420-485`); a failing `SOPS_AGE_KEY_CMD` reports its standard error (#2316, `:314-320`); verbose logs name the recipient (#2213).
    safix passes one `SOPS_AGE_KEY_FILE` and removes the others in isolated runs (`ciphertext.rs:253-278`).
15. Removed: decryption of the `bytes` value type, "which SOPS does not encrypt" (#2379, `aes/cipher.go:107-112`).
    safix's byte envelope is a JSON object of integers (`secret.rs:270-272`), not that type.
16. Build: Go 1.26.0 or later required (#2376, `go.mod` `go 1.26.0`); `golang.org/x/crypto` 0.55.0 → 0.62.0; `ProtonMail/go-crypto` 1.4.1 → 1.5.2.
    These reach safix only through a nixpkgs bump to a future tag.
17. Not touched in the range: `stores/stores.go` (the metadata safix's `document.rs` reads), `cmd/sops/codes` (exit 128 stays `CouldNotRetrieveKey`, `codes.go:26`), `cmd/sops/subcommand/filestatus`, and the creation-rule schema apart from the error line (`config/config.go` has only the hunk at `:599-602`).

### sops-nix

1. `59705de` "Add native support for ssh keys for age" and `89a234c` "Add support for SSH key cmd": new `sops.age.sshKeyFile` and `sops.age.sshKeyCmd` on NixOS, home-manager and nix-darwin (`modules/sops/common.nix:327-347`), passed as `SOPS_AGE_SSH_PRIVATE_KEY_FILE` and `SOPS_AGE_SSH_PRIVATE_KEY_CMD` (`pkgs/sops-install-secrets/main.go:1449-1461`).
   Setting either disables the import of `age.keyFile` and `age.sshKeyPaths` into `age-keys.txt` (`main.go:1408`).
   The README says `sshKeyPaths` derives age keys with ssh-to-age and that files encrypted to an SSH recipient need `sshKeyFile` instead, "making the recipients never match" otherwise (README section "Using SSH recipients directly with Age").
   safix: the system installer does both at once, ssh-to-age conversion into `age-keys.txt` (`crates/safix-core/src/install.rs:1161-1182`) and each SSH key tried natively as `SOPS_AGE_SSH_PRIVATE_KEY_FILE` (`install.rs:1289-1293` into `ciphertext.rs:553-565` and `:478-480`), so it opens files wrapped to either form.
   It affects what safix's sops-nix migration target produces; see "Corrections owed".
2. `836ec34`, `9e3ba13`, `d797e27`: the NixOS module was split into `modules/sops/common.nix` (shared options) and `modules/sops/default.nix` (systemd backend), and a `finixModules.sops` output was added for Finix, which has no systemd and installs through activation scripts (`modules/sops/finix.nix:19-39`).
   The unit edges recorded in the last survey are unchanged at their new location (`modules/sops/default.nix:61-87`), and the for-users unit keeps `WantsMountsFor` (`secrets-for-users/default.nix:33`).
   `with-environment.nix:13-17` now always exports `HOME=/var/empty` and a `PATH` of age plugins for the activation-script path, citing sops ≥ 3.10 searching `$HOME/.ssh`.
   safix sets `HOME=/var/empty` at system scope (`modules/consume/common.nix:543`); safix has no Finix module.
3. `1e679f8`, `c60841d`, `031cadb`: README sections on SSH recipients and on post-quantum keys, recommending `age-keygen -pq` and warning that a secret with both a post-quantum and a classic recipient is not post-quantum safe.
   safix states the same about mixed sops files (`docs/concepts/custody.md:60-61`).
4. Remaining 10 commits: dependabot bumps, vendor hashes and CI.

### age 1.4.0

1. `8a6b623`: `age-keygen` mints a hybrid ML-KEM-768 + X25519 key unless given `-pq=false` (`cmd/age-keygen/keygen.go:70`, usage `:21-31`); `-pq` with `-y` is refused only when `-pq` is set explicitly (`:90-94`).
   safix asks by name, `-pq=true` or `-pq=false`, when the help names `-pq` (`crates/safix-core/src/identity.rs:340-363`, `:377-387`), refuses a mint of the other kind (`:353-360`), and documents it (`docs/reference/declaration-file.md:151`, `docs/guides/ci.md:31`, `CHANGELOG.md:24`).
   The typed `age_identity` generator calls `age-keygen -pq` for a hybrid key and `-y` alone otherwise (`crates/safix-core/src/typed/x25519.rs:129`, `:55`), both valid under 1.4.0.
   The check `safix-integration-age-1-4-0` builds age from the `v1.4.0` tag (`modules/flake/checks/integration.nix:22-37`, `modules/flake/rust.nix:265-267`).
   Accounted for.
2. `a5e9c48`, `24f6a86`: the `age` command warns on standard error whenever it encrypts to, or decrypts a file wrapped to, a recipient that is not post-quantum: X25519, SSH Ed25519 and RSA, P-256 tagged, and the classic plugin stanzas (`cmd/age/pqc.go:139-152`, `:206-232`).
   `AGE_PQC_REQUIRED` = `ALLOW_ONLY_DECRYPT` refuses encryption to such recipients and `YES` also refuses decryption; the default is `ALLOW_INSECURE` (`pqc.go:25-43`, `:108-113`, `:191-199`).
   `doc/age.1.ronn` ("POST-QUANTUM SECURITY") and the README ("Legacy non-PQ keys") say "Future versions of age will block encrypting with legacy non-PQ keys", naming `ALLOW_ONLY_DECRYPT` "the future default".
   This is the `age` binary only; sops links the library, whose deprecations (`b2e1f43`) print nothing.
   safix runs the `age` binary for raw age files (`ciphertext.rs:288-300`, `:1110-1117`), discards its standard error (`:318`) except in `prove_with_age_identity` (`:528`), and sets no `AGE_PQC_*` variable (`rg AGE_PQC` finds nothing in `crates`, `modules` or `docs`).
   Not accounted for; see the candidates section.
3. `1ea02ee`, `3b1dac5`, `721e481`: tagged recipients now produce `p256tagv2` and `mlkem768p256tagv2` stanzas, whose tag hashes the whole recipient instead of a 4-byte truncation that let files be linked (`tag/tag.go:125-139`, `:180-196`).
   safix's header reader treats any non-SSH stanza as unattributable (`crates/safix-core/src/age_header.rs:37-56`), so it is unaffected.
4. `2fceb23`: the encoder refuses a header with more than 1024 recipient stanzas (`internal/format/format.go:149-151`).
   [INFERENCE] A safix raw-age audience would have to exceed 1024 recipients to reach it.
5. `1228921`: armored input lines are bounded (`armor/armor.go:105-110`); `d7e9ffc`: `age` refuses when standard input and the output are the same file; `620b91b`: plugin messages have control characters replaced.
   safix pipes both streams (`ciphertext.rs:311-318`); no effect.
6. `doc/age-plugin-batchpass.1.ronn` changed in one line only; `age-plugin-batchpass` already exists at `v1.3.2` (`cmd/age-plugin-batchpass` is in the tree and the diff modifies, not adds, its man page).
   safix has no use for it.

## Feature inventory

### sops

| Feature (upstream source) | safix |
|---|---|
| `encrypt`, `decrypt` subcommands (`main.go:822`, `:960`) | has it: drives both (`sops/mod.rs:143-147`, `:222-230`) |
| `set --value-stdin --idempotent` (`main.go:1496-1533`) | has it: in-place writes (`ciphertext.rs:1070-1076`) |
| `updatekeys` (`main.go:755`) | has it: `safix fix` re-wraps (`sops/mod.rs:295-315`, `docs/reference/cli/drift-and-convergence.md:89`) |
| `rotate`, a new data key (`main.go:1153`, `cmd/sops/rotate.go:72`) | lacks it; see candidates |
| `unset` (`main.go:1634`) | different mechanism: safix rewrites documents itself; `rg` finds no `unset` call |
| `edit` (`main.go:1329`) | different mechanism: `safix edit` stages and re-encrypts (`crates/safix-core/src/edit.rs`) |
| `exec-env`, `exec-file` (`main.go:206`, `:314`) | different mechanism: `safix run` and `safix env` (`README.md:274-279`) |
| `filestatus` (`main.go:541`) | different mechanism: `sops/document.rs` reads metadata without decrypting (`sops/mod.rs:6-8`) |
| `publish` (`main.go:407`), `keyservice` (`main.go:501`), `groups add/delete` (`main.go:582-720`) | not applicable: safix keeps ciphertext in git, runs sops locally and writes one key group per rule (`declaration_file/policy.rs:222-233`) |
| Creation rules: `path_regex`, `key_groups` with `age` and `pgp` (`config/config.go:179-188`) | has it: `safix fix` writes them (`declaration_file/policy.rs:189-233`) |
| `shamir_threshold` (`config.go:189`) | not applicable: rules carry one group; documents that carry thresholds are read as unsupported (`sops/document.rs:24`) |
| `encrypted_regex` family, `mac_only_encrypted` (`config.go:190-196`) | not applicable: safix encrypts every leaf (`ciphertext.rs:1151-1153`) and declines in-place updates for other policies (`sops/document.rs:314-345`) |
| Formats yaml, json, dotenv, ini, binary | has it (`ciphertext.rs:43-71`), plus raw age |
| age X25519, hybrid `age1pq1`, plugin recipients | has it (`adduser.rs:247-284`; card recipients `age1yubikey1` as recovery only, `adduser.rs:253-256`) |
| age tagged `age1tag1`, `age1tagpq1` (main only, `age/keysource.go:504-510`) | lacks it |
| SSH recipients and `SOPS_AGE_SSH_PRIVATE_KEY_FILE` (`age/keysource.go:46`) | has it (`ciphertext.rs:478-480`, `install.rs:1289-1293`) |
| `SOPS_AGE_KEY_CMD`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD` (`age/keysource.go:36`, `:43`) | lacks it as an installer option; removed in isolated runs (`ciphertext.rs:254-258`) |
| PGP | has it (`pgp:` recipients, `adduser.rs:272-276`; `SOPS_GPG_EXEC` from `SAFIX_GPG`, `sops/mod.rs:321-325`) |
| AWS, GCP, Huawei Cloud KMS, Azure Key Vault, HC Vault Transit | not applicable: shown as unsupported recipients (`sops/document.rs:151-156`); recipients are age, SSH or PGP (`docs/concepts/custody.md:41`) |
| `SOPS_HC_VAULT_ALLOWLIST` | has it: forced to `none` by default (`ciphertext.rs:154-160`) |
| `SOPS_AZKV_ALLOWLIST` (main only) | lacks it |

### sops-nix (NixOS options at `modules/sops/common.nix` and `default.nix`; home-manager at `modules/home-manager/sops.nix`; nix-darwin at `modules/nix-darwin/default.nix`)

| sops-nix option | safix |
|---|---|
| `sops.secrets.<n>.name`, `key`, `path`, `format`, `mode`, `owner`, `uid`, `group`, `gid` (`common.nix:47-126`) | has it (`modules/consume/common.nix:45-118`); `format` adds `age`; `group` defaults to null where sops-nix defaults to the owner's group (`common.nix:114` upstream, `:56-60` safix) |
| `sops.secrets.<n>.sopsFile` (`common.nix:127-133`) | has it on `safix.importedSecrets` (`common.nix:103-106`); registry entries are resolved, not written (`common.nix:284-288`) |
| `sops.secrets.<n>.sopsFileHash` (`common.nix:134-140`) | lacks it; `installer.validate` includes the hash in the manifest (`common.nix:487-491`) |
| `restartUnits`, `reloadUnits` (`common.nix:141-158`) | has it, also at home scope and on darwin through launchctl (`common.nix:71-80`) |
| `neededForUsers` (`common.nix:159-167`, darwin `:136`) | has it on NixOS (`installer.nix:221-248`); refused at home scope and on darwin (`common.nix:119-123`) |
| `defaultSopsFile`, `defaultSopsFormat`, `defaultSopsKey` (`common.nix:183-206`) | not applicable: safix chooses the file from the declarations (`README.md:4`) |
| `validateSopsFiles` (`common.nix:208-215`) | has it as `safix.installer.validate` (`common.nix:487-491`) |
| `keepGenerations` (`common.nix:217-223`) | has it (`common.nix:492-496`) |
| `log` (`common.nix:225-237`), default both classes | has it, default none (`common.nix:502-511`) |
| `environment` (`common.nix:239-252`) | has it (`common.nix:522-526`) |
| `package`, `validationPackage` (`common.nix:254-277`) | has it (`common.nix:471-486`) |
| `useTmpfs` (`common.nix:279-297`) | has it, with tmpfs mounted `noswap` and ramfs fallback (`installer.nix:107-111`) |
| `useSystemdActivation` (`default.nix:34-48`) | has it (`installer.nix:112-119`) |
| `age.keyFile`, `age.plugins` (`common.nix:300-315`) | has it as `identity.keyFile` and `installer.agePlugins` (`common.nix:309-313`, `:527-531`) |
| `age.generateKey` (`common.nix:317-325`) | has it at home scope only, classic X25519 asked by name (`home.nix:123-127`); lacks it on NixOS and darwin |
| `age.sshKeyPaths`, defaulting to ed25519 host keys (`common.nix:349-359`, `default.nix:16-26`) | has it as `identity.sshKeyPaths` and derived host keys (`installer.nix:132-166`, darwin `darwin.nix:137-166`), used both converted and native |
| `age.sshKeyFile` (`common.nix:327-337`) | different mechanism: `identity.sshKeyPaths` is also tried natively (`ciphertext.rs:553-565`) |
| `age.sshKeyCmd` (`common.nix:339-347`) | lacks it |
| `gnupg.home`, `gnupg.sshKeyPaths`, `gnupg.package` (`common.nix:362-390`) | `gnupg.home` has it as `identity.gnupgHome` (`common.nix:319-323`); `gnupg.sshKeyPaths` (RSA host keys as GPG keys) lacks it; the GnuPG package is fixed (`common.nix:537-540`) |
| `gnupg.qubes-split-gpg` (home-manager `sops.nix:325-336`) | lacks it |
| `templates.<n>.content`, `path`, `mode`, `owner`, `group`, `uid`, `gid`, `restartUnits`, `reloadUnits` (`templates/default.nix:27-110`) | has it (`common.nix:127-143`) |
| `templates.<n>.file` (`templates/default.nix:83-91`) | lacks it |
| `templates.<n>.name` (`templates/default.nix:27-33`) | lacks it; the attribute name is used (`common.nix:138`) |
| `placeholder` (`templates/default.nix:116-127`) | has it, read-only (`common.nix:296-307`) |
| home-manager `defaultSymlinkPath`, `defaultSecretsMountPoint` (`sops.nix:186-201`) | has it as `installer.symlinkPath` and `secretsMountPoint` (`common.nix:512-521`) |
| home-manager restart through `systemctl --user` | sops-nix home secrets have no `restartUnits` (`sops.nix:14-78`); safix has it (`common.nix:71-75`) |
| nix-darwin module | has it (`modules/consume/darwin.nix`) |
| `finixModules.sops` (`flake.nix`, `modules/sops/finix.nix`) | lacks it |
| No sops-nix counterpart | safix adds `installer.timeout` (`common.nix:497-501`), `installer.afterUnits` and `afterActivation` (`installer.nix:120-129`), `identityPreflight` (`home.nix:104-108`), `rotation.*` (`home.nix:128-195`), `secretspecProvider.enable` (`nixos.nix:30`, `home.nix:109`) |

### age 1.4.0

| Feature | safix |
|---|---|
| Hybrid keys by default in `age-keygen` | accounted for: kind asked by name (`identity.rs:340-363`) |
| Post-quantum warnings and `AGE_PQC_WARNINGS` | standard error discarded (`ciphertext.rs:318`); no mention in docs |
| `AGE_PQC_REQUIRED` and the announced block on encrypting to classic keys | lacks it; see candidates |
| Tagged recipients and `v2` stanzas | lacks `age1tag1` and `age1tagpq1` recipients (`adduser.rs:252-284`) |
| `age-plugin-batchpass` | not applicable: safix never encrypts to a passphrase |
| SSH recipients | has it (`adduser.rs:267-269`); upstream now labels them not post-quantum (README, "SSH keys are also not post-quantum") |

## Status of the sops-nix bugs the last survey said safix shared

All three were fixed in commit `c0689674` (2026-11-04, "feat(installer): order units before sysinit and shutdown, use WantsMountsFor, accept generateHostKeys, fall back to ramfs").

| Bug (`upstream-survey-2026-11.md`) | safix today | Test |
|---|---|---|
| 3.1 main unit not ordered before `sysinit.target` | fixed: `before = [ "sysinit.target" ] ++ before` on both units (`installer.nix:98`); `afterUnits` naming a service with default dependencies is refused (`:68-74`, `:180-183`) | `modules/flake/checks/installer.nix:629`, `:744`; VM assertion `installer-vm.nix:417-418` |
| 3.2 no shutdown edges | fixed on the main unit: `before` and `conflicts` `shutdown.target` (`installer.nix:252-259`); the early unit deliberately has none (`:243-246`) | `installer.nix:770-782`; VM `installer-vm.nix:420-422` |
| 3.3 `RequiresMountsFor` loop (#962) | fixed: `WantsMountsFor` on both units (`installer.nix:101`); upstream's main unit still has `RequiresMountsFor` (`modules/sops/default.nix:87`) | `installer.nix:631`; VM reboot `installer-vm.nix:217-222`, `:534` |
| 3.4 `generateHostKeys` | fixed (`installer.nix:147-150`) | `installer.nix:903`, `:981-990` |

## Candidates for adoption

1. A new data key when an audience narrows in place.
   Upstream: `sops rotate` draws a new data key (`cmd/sops/rotate.go:72`); `updatekeys` re-wraps the existing one (`updatekeys.go:103-109`) and `set` re-encrypts with the existing one (`cmd/sops/set.go:61-63`).
   safix: when a group shrinks, the file stays in place (`docs/guides/after-removing-access.md:40`), `safix fix` runs `updatekeys` (`sops/mod.rs:295-315`), and the remedy step `safix set` writes through `sops set` whenever the file exists (`crates/safix-core/src/set.rs:404-406`, `ciphertext.rs:1029-1091`); `generate.rs:1091` calls the same function.
   So the new value is encrypted under the data key the removed member could already unwrap from any earlier commit with their own identity.
   [INFERENCE] That member can then read the new value from the new commit, which contradicts "The only remedy is a new value" (`docs/concepts/threat-model.md:52`) and the revocation rule (`docs/concepts/custody.md:99-104`) for the narrowed-group case; a removed grant moves the entry to a new file with a fresh data key (`after-removing-access.md:42`) and is not affected.
   Correction, 2026-12-24: the inference was reproduced by `crates/safix/tests/data_key_replacement.rs` for `set`, `generate --regenerate` and `rotate`, and is fixed for 0.6.1; a removed grant moves the entry to its new audience's file, which may already exist, and which the removed member never held a data key for unless that file was itself narrowed earlier.
   Gain: revocation holds for new values.
   Cost: in `safix fix`, run `sops rotate -i` (or a fresh `encrypt`) instead of, or after, `updatekeys` for every file whose audience shrank, which `check` already detects (`after-removing-access.md:40`); one module (`sops/mod.rs` plus its callers in `fix.rs`), small, not breaking; every value in the file is re-encrypted, so the diff is the whole file.
   Security: closes a confidentiality gap; no new exposure.
   Recommendation: adopt, after a test that decrypts a post-narrowing value with the removed identity and the old data key reproduces the gap.
2. `SOPS_AZKV_ALLOWLIST=none` beside the Vault allowlist.
   Gain: a committed file naming an attacker's Key Vault URL cannot make a safix-run sops call out with the operator's Azure credentials, the same shape as GHSA-jgf3-f6rg-8x3h.
   Cost: three lines in `deny_vault_servers_by_default` (`ciphertext.rs:154-160`) and a paragraph in `docs/reference/environment.md`; not breaking; ineffective until a sops release carries the variable, harmless before.
   Security: removes an outbound credential path for a recipient type safix never supports.
   Recommendation: adopt.
   No advisory is attached to #2385 in the commit or PR title; the threat model is inferred from the Vault advisory.
3. Post-quantum policy for raw age and the default kind.
   age 1.4.0 warns on every classic encryption and announces that a future default will refuse it (`doc/age.1.ronn`, `pqc.go:25-43`).
   safix mints classic X25519 by default (`crates/safix/src/usage.rs:60-64`), derives host identities from SSH Ed25519 host keys (`installer.nix:132-166`), and raw-age writes through the `age` binary with its standard error discarded (`ciphertext.rs:318`).
   When the default flips, or when an operator exports `AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT`, every raw-age write to a classic or SSH audience fails as "age --encrypt exited with status 1" with the reason hidden (`ciphertext.rs:397-442`).
   Smallest step: name `AGE_PQC_REQUIRED` in the refusal when `age --encrypt` fails, and document the variable in `docs/reference/environment.md`; small, not breaking.
   Larger step: make `--hybrid` the default for `keygen` and `init`; breaking for scripts that expect a 62-character recipient, and every sops file wrapped to a hybrid recipient grows by about 4.8 KB (`docs/reference/cli/people-and-identities.md:40`); host identities from SSH keys have no post-quantum form in age.
   Recommendation: adopt the smallest step; the default kind needs the owner's decision.
4. Tagged recipients `age1tag1…` and `age1tagpq1…`.
   Gain: hardware keys through the tag recipient types that sops main (`age/keysource.go:504-510`) and age (`cmd/age/parse.go:38-40`) accept, including a post-quantum hardware form.
   Cost: extend `refuse_bad_recipient` (`adduser.rs:252-284`) and the hardware prefix test (`adduser.rs:40`, `enroll/identity.rs:96`); needs a sops release that carries #2266 before files can be written.
   Security: a tag recipient needs a physical key, so it belongs where card recipients go today, among recovery identities (`docs/concepts/custody.md:51-52`).
   Recommendation: needs the owner's decision, and waits on a sops tag; see "Not established" for the plugin side.
5. `sshKeyCmd`-style identity commands for the installer.
   Gain: a host key held by an agent or a command, not a file.
   Cost: a new option in `modules/consume/common.nix` and manifest field in `install.rs`; sops already reads `SOPS_AGE_SSH_PRIVATE_KEY_CMD` and `SOPS_AGE_KEY_CMD`.
   Security: a command string runs as root at boot; it must come from the Nix store, and a hanging command is bounded by `installer.timeout` (`common.nix:497-501`).
   Recommendation: do not adopt without a user asking; no safix issue or doc asks for it.
6. `templates.<n>.file`.
   Gain: a template kept as a file beside its service configuration.
   Cost: one option and a `builtins.readFile` in `common.nix:127-143`; not breaking.
   Security: unchanged, the text is public either way (`common.nix:134`).
   Recommendation: adopt if a user asks; low cost.
7. `age.generateKey` at system scope.
   safix has it at home scope (`home.nix:123-127`).
   Gain: a host with no SSH key gets an identity on first boot.
   Cost: an activation step in `installer.nix` and `darwin.nix`.
   Security: the recipient still has to be declared before anything decrypts, so the first boot installs nothing.
   Recommendation: needs the owner's decision.
8. Finix module.
   Recommendation: do not adopt; safix's system installer is systemd units or NixOS activation scripts (`installer.nix:191-272`), and no safix doc names Finix.

## Corrections owed in safix now

1. `docs/guides/nix-darwin.md:205-206` says sops-nix accepted `reloadUnits` on darwin and wrote "NixOS's activation lists on darwin".
   sops-nix's nix-darwin module declares no `restartUnits` or `reloadUnits` option, at `b18e01c` and at `031cadb` (`git show <rev>:modules/nix-darwin/default.nix | grep restartUnits` finds nothing; the options are listed at `modules/nix-darwin/default.nix:43-140`), and `sops-install-secrets` writes the lists only when their directory exists (`pkgs/sops-install-secrets/main.go:1086-1095`).
   A configuration setting `reloadUnits` there fails evaluation in sops-nix rather than being accepted.
   Line 204 (`neededForUsers`) is accurate: the option exists (`modules/nix-darwin/default.nix:136`).
2. `docs/guides/migrating-from-sops-nix-and-agenix.md:105` says importing the generated module "is the whole of the wiring".
   For the sops-nix target and a destination wrapped to an SSH public-key recipient, sops-nix opens it only with `sops.age.sshKeyFile` or `sshKeyCmd` (sops-nix README, "Using SSH recipients directly with Age"; `main.go:1449-1461`), which exist from `59705de` onward; its default `sshKeyPaths` converts with ssh-to-age and does not match.
   safix's migration accepts SSH recipients (`docs/reference/migration-plan.md:85`) and emits no identity options (`crates/safix-core/src/migrate.rs:622-679`).
   The guide and `docs/reference/migration-plan.md:156-158` should name that requirement beside the existing `311ef94` caveat.
3. `docs/notes/research/upstream-survey-2026-11.md:22` says `adduser.rs:247-249` refuses hybrid recipients by shape; `adduser.rs:258-266` now accepts them.
   The note is a dated record; no edit is needed unless notes are kept current.
4. Not owed: `README.md:38`, `docs/reference/declaration-file.md:150-151` and `modules/flake/release/install.txt:13-14` name sops 3.13.3, age 1.3.2 and 1.4.0; 3.13.3 is still the latest sops tag, and `nix eval --inputs-from . --raw nixpkgs#sops.version` and `nixpkgs#age.version` print `3.13.3` and `1.3.2`.
   The pins are nixpkgs' (`modules/flake/rust.nix:134-145`, `modules/flake/devshell.nix:8-10`, `modules/consume/common.nix:547-558`, `installer.nix:81-87`), with age 1.4.0 overridden only for the one check (`integration.nix:22-37`).

## Not established

- Whether the post-narrowing exposure in candidate 1 is exploitable as stated: established from code reading of sops `set.go:61-63` and `updatekeys.go:103-109` and safix `set.rs:404-406`; not reproduced by running it.
  Whether `safix rotate` reaches `write_candidate` was not traced past `generate.rs:1091`.
- Whether any sops security advisory accompanies #2385 (`SOPS_AZKV_ALLOWLIST`); the GitHub advisory list was not fetched.
- age 1.4.0's GitHub release notes; only the tree and commit messages were read.
- Whether an `age-plugin-yubikey` release prints `age1tag1` recipients: the local copy `~/ghq/github.com/str4d/age-plugin-yubikey` at `cafbc75` (2026-04-24) lists it under "Unreleased" (`CHANGELOG.md:9-24`) and has no `p256tagv2` code (`rg p256tagv2 src` finds nothing).
  If such a release lands, safix's enrollment, which captures `age1yubikey1` recipients (`enroll/identity.rs:96`), would see a different prefix; and files wrapped by age 1.4.0 or sops main to a tag recipient use `v2` stanzas that plugin copy does not recognise.
  The copy may be stale; it was not fetched.
- Whether sops-nix's darwin `neededForUsers` installs anything usable on nix-darwin; the darwin `secrets-for-users` module was not read.
- The sops commits merged in the range whose code I read only by commit message, listed under "Range surveyed".
- Whether any INI or dotenv value safix accepts today depended on the INI and dotenv behaviour changed by #2293, #2315, #2354, #2378 and #2388.
- Counts of sops commits since `v3.13.3`: the shallow clone cannot answer.
