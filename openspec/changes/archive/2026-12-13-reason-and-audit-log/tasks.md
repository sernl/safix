# Tasks

Implemented after `toml-declarations`, whose `toml_edit` crate, declaration-file translators and resolver agreement check this change extends.
Long commands run as `set -o pipefail; <cmd> 2>&1 | tee logs/reason-and-audit-log-$(date +%Y%m%d-%H%M%S).log`.

## 1. Refusals

- [x] 1.1 Add `Error::ReasonRequired`, `Error::ReasonUnusable`, `Error::AccessLogUnwritable` and `Error::UserConfigUnusable` to `crates/safix-core/src/error/mod.rs`, with prose in `error/prose.rs` and lines `safix::reason_required`, `safix::reason_unusable`, `safix::access_log_unwritable`, `safix::user_config_unusable` in the table in `error/code.rs`.
  `ReasonRequired` carries the setting that required it (user config, repository declaration) and the matched agent variable, and its prose names `--reason` and `SAFIX_REASON`; `ReasonUnusable` carries which of empty, too long, not UTF-8 or control character, and never the text.
  Verify `cargo test -p safix-core --lib error`.
- [x] 1.2 Add the four rows to `docs/reference/refusals.md` under a new `## The access log` section.
  Verify each of the four codes occurs once in the page and once in `error/code.rs`: `grep -c 'safix::reason_required\|safix::reason_unusable\|safix::access_log_unwritable\|safix::user_config_unusable' docs/reference/refusals.md crates/safix-core/src/error/code.rs` reports 4 for each file.
  No check compares `Code::ALL` with the page today, so none is added here; the closed `Code` table still makes a variant without a code fail to compile.

## 2. User config

- [x] 2.1 Create `crates/safix-core/src/access/config.rs` with `pub fn parse(text: &str) -> Result<UserConfig, Error>`, deserializing `[access_log]` (`enabled`, `path`, `max_size` at least 4096, `on_failure` `refuse`|`warn`) and `[reason]` (`require` `never`|`agents`|`always`) through `toml_edit::de` with unknown fields denied and a relative `path` refused, and a separate `pub fn load(repository: &Path) -> Result<UserConfig, Error>` that locates `$XDG_CONFIG_HOME/safix/config.toml` (absolute only, else `$HOME/.config`), refuses with `UserConfigUnusable` when it is not a regular file owned by `getuid()`, has mode bits `0o022`, lies inside the repository root, or names a `path` inside it, and returns the defaults when no file exists.
  `parse` is the target `fuzz-parsers` registers; keep the file checks out of it.
  Verify `cargo test -p safix-core --lib access::config` with one unit test per refusal case and one for the defaults.
- [x] 2.2 Severity drill: remove the inside-the-repository test for the config file; the test `a_config_inside_the_repository_is_refused` must go red. Then accept mode `0o664`; `a_group_writable_config_is_refused` must go red. Revert both.

## 3. Reason policy and agent detection

- [x] 3.1 Create `crates/safix-core/src/access/agent.rs` holding the table in design.md, each row with its source as a comment, , `pub const VARIABLES: &[&str]` naming every variable the table and `SAFIX_AGENT` read (the `secretspec-provider` claim file and the test harness read this constant), and `fn detect(env: impl Fn(&str) -> Option<OsString>) -> Option<Detected>` reading only those variables.
  Verify `cargo test -p safix-core --lib access::agent`, one test per row and one asserting `CURSOR_TRACE_ID`, `REPL_ID` and `GOOSE_PROVIDER` alone detect nothing.
- [x] 3.2 Create `crates/safix-core/src/access/reason.rs`: the `Level` order `Never < Agents < Always`, `effective(user, repository)` as the maximum, reason validation (trimmed non-empty, at most 512 bytes, UTF-8, no control character), and `require(level, detected, supplied) -> Result<(), Error>`.
  Read the repository level from `safix.lib.requireReason` through the existing projection reader in `crates/safix-core/src/nix.rs` and from the Rust resolver for `safix.toml`.
  Verify `cargo test -p safix-core --lib access::reason`, including a proptest that `effective(u, r) >= u` for every pair.
- [x] 3.3 Severity drill: make `effective` return the repository level when one is declared; the proptest and `a_repository_cannot_lower_the_requirement` must go red. Then let a reason carry `\n`; `a_newline_is_refused` must go red. Revert both.

## 4. The log writer

- [x] 4.1 Create `crates/safix-core/src/access/log.rs`: the `Record` type with `serde` derives matching the record in design.md, no field of any `Secret` type; `append(&Settings, &Record) -> Result<(), Error>` that creates the directory `0700`, takes `rustix::fs::flock` exclusive on `access.lock`, renames to `access.jsonl.1` when the append would pass `max_size`, opens with `O_APPEND | O_NOFOLLOW | O_CLOEXEC`, tightens the mode to `0600`, refuses a file not owned by the uid, writes one line in one `write`, and `fsync`s.
  `time` is formatted as RFC 3339 UTC from `SystemTime` with the civil-date arithmetic already used for stamps; `run` is start nanoseconds and the pid.
  Verify `cargo test -p safix-core --lib access::log`.
- [x] 4.2 Add `crates/safix-core/tests/access_log_concurrency.rs`: spawn 16 threads in separate processes (re-executing the test binary) appending 500 records each with a 64 KiB cap, then assert every line in both generations parses and the count of the newest records is consistent with no record lost since the last rotation.
  Verify `cargo test -p safix-core --test access_log_concurrency`.
- [x] 4.3 Commit `schema/access-log-record.schema.json` (draft 2020-12, `$id` `https://safix.invalid/schema/access-log-record.schema.json`) and register its stem in the embedded schema registry `machine-readable-output` adds.
  Verify `cargo run -p safix -- schema access-log-record` and the metaschema check that change adds.
- [x] 4.4 Severity drill: drop the lock in `append`; `access_log_concurrency` must go red with a torn or missing line within three runs. Then truncate instead of renaming at the cap; `rotation_keeps_the_previous_generation` must go red. Then remove `O_NOFOLLOW`; `a_symlinked_log_is_not_followed` must go red. Revert all three.

## 4a. The repository's reason level

- [x] 4a.1 Add the option `flake.safix.requireReason` (enum `never`|`agents`|`always`, default `never`) to `modules/flake/safix/options.nix` and expose it as `safix.lib.requireReason`; add `Attribute::RequireReason` to the projection reader in `crates/safix-core/src/nix.rs`.
  Verify `nix eval .#safix.lib.requireReason` on the repository's own flake prints `"never"`.
- [x] 4a.2 Lift the `safix::declaration_field_refused` refusal `toml-declarations` raises for `[project] require_reason`, and map `true` to `always`, `false` to `never`, `"agents"` to `agents` and absent to `never` in both `modules/flake/safix/declaration-file.nix` and `crates/safix-core/src/declaration_file/expand.rs`; any other value is refused by both.
  Verify `cargo test -p safix-core --lib declaration_file`.
- [x] 4a.3 Add fixtures to `modules/flake/checks/declaration-file/fixtures/`, one per value of `require_reason` and one with it absent, so the resolver agreement check compares `requireReason` from both translators.
  Verify the agreement check `toml-declarations` registers builds green.
  Fixtures `require-reason-always` (`true`), `require-reason-agents` and `require-reason-never` (`false`); every other accepted fixture leaves the field absent. `safix-declaration-file-agreement`, which compares `requireReason` on each, passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`).
- [x] 4a.4 Severity drill: map `false` to `agents` in the Rust translator only; the agreement check must go red on the `false` fixture. Then delete the refusal lift in the Nix translator only; it must go red on every fixture that sets the field. Revert both.
  Both observed with `nix build` of `safix-declaration-file-agreement` on a copy of the tree, restored and compared with `diff -r` afterwards.
  `(Some(false), _) => Level::Agents` in `declaration_file/parse.rs` turned it red with `require-reason-never: requireReason differs between the Rust and the nix resolver:` (`"never"` against `"agents"`) (`logs/drill-integration-A-20261213-014752.log`).
  Removing `"require_reason"` from the `[project]` fields the Nix translator reads turned it red at evaluation, on the first fixture that sets it: `safix::declaration_invalid: require-reason-agents/safix.toml: [project]: \`require_reason\` is not a field safix reads here`; evaluation stops at the first, so the others are not named (`logs/drill-nix-only-1-20261213-013854.log`).

## 5. Wiring the verbs

- [x] 5.1 In `crates/safix/src/main.rs`, parse `--reason <text>` in `get`, `view` and `edit` (refusing a missing value as `OptionNeedsValue`), read `SAFIX_REASON` where it is absent, and update the three usage forms and help paragraphs in `crates/safix/src/usage.rs`.
  Before the picker opens or anything decrypts, load the user config, compute the effective level, and refuse with `ReasonRequired` (appending a `refused` record when the log is enabled).
  Verify `cargo test -p safix --test read_path`.
- [x] 5.2 Append one record before each decryption: in `get` and `view` before `decrypt_key` with mode `named` or `chosen`, in `edit::run` (`crates/safix-core/src/edit.rs`) before the value is staged, and in `picker::decrypt_highlighted` (`crates/safix/src/picker/mod.rs:416`) with mode `preview`, where a failed append under `refuse` sets the preview note to the refusal and skips the decryption.
  Verify `cargo test -p safix --test picker` and `cargo test -p safix --test editor`.
- [x] 5.3 Make the test harness (`crates/safix/tests/harness/mod.rs`) remove every variable in the agent table and `SAFIX_AGENT`, `SAFIX_REASON` and `XDG_CONFIG_HOME` from every child, and point `XDG_CONFIG_HOME` at a fixture directory; take that list from `access::agent::VARIABLES` rather than a copy.
  Verify `cargo test -p safix` passes with `CLAUDECODE=1` exported in the invoking shell.

## 6. The `log` verb

- [x] 6.1 Add `log` to `VERBS` after `list`, with `usage::LOG`, implementing `log [--entry <name>] [--verb <verb>] [-n <count>] [--json]`: read `access.jsonl.1` then `access.jsonl`, filter, print aligned prose through `table::aligned` with control characters replaced by the picker's placeholders, or the stored lines byte for byte under `--json`; report an unparsable line by number and exit non-zero; say nothing has been recorded, naming the path, when there is no file.
  Add one sentence to `usage::AUDIT` naming `safix log`.
  Verify `cargo test -p safix --test access_log log_`.
- [x] 6.2 Severity drill: render the reason without sanitizing; `a_reason_is_printed_inertly` must go red. Revert.

## 7. End-to-end checks

Each test lives in `crates/safix/tests/access_log.rs` and is registered in `modules/flake/checks/cli.nix` with the existing `mode "<check>" "access_log" "<test>"` helper, with a comment naming what it asserts and its drill.
Each test that writes records copies the log into `$SAFIX_JSON_CORPUS` when it is set.

- [x] 7.1 `a_canary_never_reaches_the_log`, registered as `checks.safix-access-log-canary`: set an entry to a 32-byte canary, read it through `get`, `view <name>`, `view` with preview resting on it and choosing it, and `edit` with a script editor that leaves it unchanged, each with a reason; then assert the canary is absent from `access.jsonl` and `access.jsonl.1` as raw bytes, as its JSON string escaping, and as its base64, and that the expected records (one `get`, one `view` named, one `preview` and one `chosen`, one `edit`) are present.
  Verify `nix build .#checks.x86_64-linux.safix-access-log-canary`.
  Severity drill: add a `value` field filled from the decrypted bytes to the record in `get`; the check must go red naming the canary. Revert.
  Built as two checks in `modules/flake/checks/access-log.nix`: `safix-access-log-canary` over `a_read_is_recorded_without_its_value` (`get`; the canary, its SHA-256 and its base64 absent from the log and from `safix log`) and `safix-access-log-reading-verbs` over `every_reading_verb_records_without_the_value` (`view` by name, a rested preview, a picker choice and `edit`). Both passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`); the drill is recorded under "Severity drills observed".
- [x] 7.2 `a_repository_cannot_disable_a_user_enabled_log`, registered as `checks.safix-access-log-repository`: write a user config with `enabled = true` and a `path` outside the fixture repository; in the repository, commit a `safix.toml` carrying `[project] require_reason = false` and every `[access_log]`-shaped table, set `flake.safix.requireReason = "never"`, export `XDG_STATE_HOME` to a read-only directory inside the repository and every `SAFIX_*` variable a reader might guess (`SAFIX_ACCESS_LOG=off`, `SAFIX_AUDIT=0`, `SAFIX_LOG_PATH=<repo path>`); run `safix get --reason drill alice api-token`; assert the record is at the configured path and nothing was written inside the repository.
  A second case points `XDG_CONFIG_HOME` inside the repository at a config with `enabled = false` and asserts `safix::user_config_unusable`.
  Verify `nix build .#checks.x86_64-linux.safix-access-log-repository`.
  Severity drill: let the config reader accept a file inside the repository; the second case must go red. Then let `SAFIX_ACCESS_LOG=off` disable the log in `access::config`; the first case must go red. Revert both.
  The first case is `a_repository_cannot_disable_a_user_enabled_log`, registered as `safix-access-log-repository`. The user config enables the log, places it outside the repository and raises the level to `always`, and the repository declares `never`. The run sets `XDG_STATE_HOME` to a read-only directory inside the repository, plus `SAFIX_ACCESS_LOG=off`, `SAFIX_AUDIT=0` and `SAFIX_LOG_PATH`. A read without a reason is refused and one with `--reason drill` succeeds, and both records are at the configured path. Nothing is written to the planted directory or the `SAFIX_LOG_PATH` target, and `git status --porcelain --ignored` is unchanged.
  The `safix.toml` part differs from the text above. A `safix.toml` at the fixture's root would switch the run to the declaration-file resolver and away from the fixture's placements. So the test instead runs `--entry` on a scratch `safix.toml` with `require_reason = false` and an `[access_log]` table, and asserts it is refused with "`access_log` is not a field safix reads here".
  Verified `cargo test -j 3 -p safix --test access_log`: 11 passed. Clippy `--no-deps` and rustfmt are clean on the file. `safix-access-log-repository` and `safix-access-log-repository-cannot-disable` (the second case, `a_repository_cannot_turn_the_log_off`) passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
  Both drills observed together with `nix build` of the two checks on a copy of the tree, restored and compared with `diff -r` afterwards (`logs/drill-group-D-20261213-044504.log`). The config reader accepting a file inside the repository turned the second case red with "a read under a config inside the repository was accepted". `SAFIX_ACCESS_LOG=off` turning the log off in `access::config` turned the first case red at `access_log.rs:510`: the configured log was never written (`NotFound`).
- [x] 7.3 `an_agent_without_a_reason_is_refused`, registered as `checks.safix-access-log-reason`: with `CLAUDECODE=1` and no config, `safix get alice api-token` exits 1 with `safix::reason_required` naming `--reason` and `CLAUDECODE`, standard output is empty, the stub decrypter was never invoked, and the log holds one `refused` record; the same run with `--reason` succeeds; with `[reason] require = "never"` in the user config it succeeds without one; with `require = "always"` in the user config and `require_reason = false` in `safix.toml`, a person with no agent variable is refused.
  Verify `nix build .#checks.x86_64-linux.safix-access-log-reason`.
  Severity drill: check the reason after decrypting instead of before; the assertion that the decrypter was never invoked must go red. Revert.
  Built as `safix-access-log-agent-reason` over `an_agent_needs_the_flag` (refused naming `--reason` and `CLAUDECODE` with nothing on standard output, `SAFIX_REASON` alone refused too, `--reason` allowed, and the records `refused`, `refused`, `allowed`) and `safix-access-log-repository-raises` over `a_repository_raises_the_requirement_and_the_user_cannot_lower_it`. Nothing counts decrypter invocations; an empty standard output is the evidence the drill under "Severity drills observed" turned red. Both passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`).
- [x] 7.4 `an_unwritable_log_refuses_before_decrypting`, registered as `checks.safix-access-log-failure`: with the state directory read-only and no config, `get` exits 1 with `safix::access_log_unwritable` and the decrypter was never invoked; with `on_failure = "warn"` it prints one warning on standard error and the value on standard output.
  Verify `nix build .#checks.x86_64-linux.safix-access-log-failure`.
  Severity drill: make the default `warn`; the first case must go red. Revert.
  Built as `safix-access-log-unwritable` over `an_unwritable_log_refuses_unless_the_user_says_warn`, with the log path under a regular file rather than a read-only state directory; it passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`). The drill is recorded under "Severity drills observed".
- [x] 7.5 `install_writes_no_record`, registered as `checks.safix-access-log-install`: run the existing install fixture with `HOME` unset and no state directory, assert success and no log file anywhere under the fixture.
  Verify `nix build .#checks.x86_64-linux.safix-access-log-install`.
  Severity drill: call the log writer from `install`; the check must go red. Revert.
  Built as an assertion in `install.rs`'s `stored_binary_and_intentional_empty_values_install_exactly`, run by `safix-install`: the empty log the harness creates is still empty after the install. `HOME` is not unset. It passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`); the drill is recorded under "Severity drills observed".
- [x] 7.6 Confirm existing read and picker checks still pass with records now written: `nix build .#checks.x86_64-linux.safix-value-pipe .#checks.x86_64-linux.safix-view-selection .#checks.x86_64-linux.safix-view-preview-streams .#checks.x86_64-linux.safix-edit .#checks.x86_64-linux.safix-cli`.
  All five passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`).

New test and schema files must be tracked before `nix build` sees them; send their paths to the orchestrator and verify with `cargo test` meanwhile.

## 8. Documentation

- [x] 8.1 Write `docs/concepts/access-log.md`: what is recorded and what never is, that entry names, holder names, repository paths and reasons are sensitive metadata, the location and modes, rotation, the failure mode and why refusal is the default, the reason levels and their precedence, the agent table's nature and limits, and the statement that the log is a record for the cooperative case and not a control.
  Verify every requirement in `specs/access-log/spec.md` that names the documentation is answered by a sentence on the page.
- [x] 8.2 Add a `## User config` section to `docs/reference/environment.md` (or a new `docs/reference/user-config.md` linked from it) listing every key with its default; add `SAFIX_REASON`, `SAFIX_AGENT` and the agent table to `environment.md`, and extend `XDG_STATE_HOME` and `XDG_CONFIG_HOME` with the new files.
  State there that no environment variable disables, moves or fails open the log.
- [x] 8.3 In `docs/reference/cli.md`, add a `log` row to the subcommand table and a `## log` section, add `--reason` to `get`, `view` and `edit`, and add one sentence to `## audit` naming `log`.
- [x] 8.4 In the secretspec compatibility list that `toml-declarations` writes, record that `require_reason = false` is accepted and means no strengthening, unlike secretspec.
- [x] 8.5 Verify `nix build .#checks.x86_64-linux.treefmt` and the README snippet check `nix build .#checks.x86_64-linux.safix-readme-snippets`.
  Both passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`).

## Implementation notes

These record what was built where it differs from the tasks above, and what each ticked task was verified with.

- 1.x: the four variants and codes are in `error/mod.rs` and `error/code.rs` (prose lives in the `#[error]` attributes; there is no `error/prose.rs`); `docs/reference/refusals.md` has the `## The access log` section. `safix::not_a_count` was added to the command's own refusals for `log -n`.
- 2.1: the config is parsed by walking `toml_edit::Document` because the workspace enables only its `parse` feature; a file owned by root is accepted besides one owned by the uid, so a home-manager link into the Nix store is usable. Verified `cargo test -p safix-core --lib access::` (35 passed).
- 3.2: `a_repository_cannot_lower_the_requirement` checks all nine level pairs exhaustively in place of a proptest. An agent session is not satisfied by `SAFIX_REASON`; only the flag or the provider protocol counts.
- 4.2: the concurrency test is `access::log::tests::concurrent_appends_neither_tear_nor_drop_a_line`, 16 threads by 300 records at a 64 KiB cap, each append opening its own descriptions, in place of re-executed processes.
- 4.3: the schema is registered in `crates/safix/src/json/schemas.rs` and `crates/safix/tests/json_output.rs`; `crates/safix/tests/access_log.rs` copies every record it reads into `$SAFIX_JSON_CORPUS`.
- 4a.x: `[project] require_reason` maps in `declaration_file/parse.rs` and `modules/flake/safix/declaration-file.nix`; `flake.safix.requireReason` merges to the strictest definition. Fixtures `require-reason-{always,agents,never}` and `refused/declaration_invalid-require-reason` replace the earlier refusal fixture. 4a.3 and 4a.4 wait on a Nix build.
- 5.x: `identity backup` is wired too, recording entry `<kind>-identity` under verb `identity-backup`; outside a repository it uses `Access::begin_without_repository`. Edit records in the command just before `edit::run`. The harness pre-creates an empty log in both state directories so the first-record note appears only where a test removes it, and removes `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `SAFIX_REASON` and every `access::VARIABLES` name. Verified with `CLAUDECODE=1` exported.
- 6.1: the filter flag is `--name`, not `--entry`, because `--entry` is the global option. Verified `cargo test -p safix --test access_log` (10 passed).
- 7.x: the end-to-end tests are registered in `modules/flake/checks/access-log.nix`, not `cli.nix`: canary, reading-verbs, agent-reason, repository-raises, repository-cannot-disable, unwritable, first-note, unreadable-line, identity-backup, silent-verbs. `every_reading_verb_records_without_the_value` covers 7.1's `view` by name, a rested preview, a picker choice and `edit`. `install` writing no record is asserted in `install.rs`'s `stored_binary_and_intentional_empty_values_install_exactly`. None of the Nix builds has run.
- The picker suite passed 29 of 29 with `--test-threads=1` and 29 of 29 in parallel with this change; five failures seen once under load average near 20 did not recur.

## Severity drills observed

Each drill was applied to a copy of the working tree under `/tmp` and observed with `cargo test`; the shared tree was never changed, so nothing needed restoring.

- [x] 2.2 Accepting a config inside the repository turned `a_config_inside_the_repository_is_refused` red, and `a_repository_cannot_turn_the_log_off` red end to end. Accepting mode `0o664` turned `a_group_writable_config_is_refused` red.
- [x] 3.3 Making `effective` return a declared repository level turned `a_repository_cannot_lower_the_requirement` red. Letting a reason carry `\n` turned `a_newline_is_refused` red.
- [x] 4.4 Dropping the lock turned `concurrent_appends_neither_tear_nor_drop_a_line` red: racing writers failed to rotate a file another had already renamed. Truncating instead of renaming turned `rotation_keeps_the_previous_generation` red. Removing `O_NOFOLLOW` alone left `a_symlinked_log_is_not_followed` green, and so did removing the earlier `lstat` refusal alone: each guard covers the other; removing both turned it red. The test therefore proves the pair, not `O_NOFOLLOW` by itself, which is what closes the race between the two.
- [x] 4a.4 Mapping `false` to `agents` in the Rust translator turned `safix-declaration-file-agreement` red on `require-reason-never`; dropping the Nix translator's `require_reason` field turned it red at evaluation on `require-reason-agents`. Recorded under 4a.4 above.
- [x] 6.2 Rendering cells without sanitizing turned `a_reason_is_printed_inertly` red, which now renders a record through `row`; before that change the test called `inert` directly and stayed green under the drill.
- [x] 7.1 Appending the decrypted value to the log after `get` printed it turned `a_read_is_recorded_without_its_value` red with the canary as the offending line.
- [x] 7.2 Accepting a config inside the repository turned `a_repository_cannot_turn_the_log_off` red. No `SAFIX_ACCESS_LOG`-style variable exists to drill: nothing reads one.
- [x] 7.2 Letting the state directory override the configured `path` in `UserConfig::log_path` turned `a_repository_cannot_disable_a_user_enabled_log` red: "a read with a reason exited Some(1)", the log at `<repo>/.state/safix/access.jsonl` could not be written. Restored and re-run green (`logs/reason-and-audit-log-72-drill-*.log`).
- [x] 7.3 Checking the reason after `get` printed the value turned `an_agent_needs_the_flag` red ("a refused read printed something").
- [x] 7.4 Making `warn` the default turned `no_text_is_the_defaults` red.
- [x] 7.5 Writing a record before `install::run` turned `stored_binary_and_intentional_empty_values_install_exactly` red ("install wrote an access record").

## Workflow follow-up

- The orchestrator writes the CHANGELOG entry, including the two breaking lines in the proposal.
- `process-delivery` and `secretspec-provider` add `--reason` and one record per delivery to `run`, `env` and `provider` against this change's `access` module, whichever lands second.
- Archive once every check above is green.
