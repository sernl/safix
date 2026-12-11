# Tasks

Every `cargo test` below runs from the repository root in the dev shell; every `nix build` names `.#checks.x86_64-linux.<check>`.
`checks.safix-integration` (`modules/flake/rust.nix:147`) compiles and runs the whole integration suite, and each `cli.nix` entry runs one test of it through `mode "<check>" "<test file>" "<test name>"`.
New files must be tracked before a `nix build` can see them; until then, verify at cargo level.
Each severity drill is performed on a scratch copy or reverted immediately, observed red, and recorded in the commit message.

## 1. Library: finding codes and the rotation plan

- [x] 1.1 Add `check::FindingCode` to `crates/safix-core/src/check.rs` through a `finding_codes!` macro shaped like `refusal_codes!` (`crates/safix-core/src/error/code.rs:26-64`), giving `FindingCode::ALL`, `FindingCode::as_str` and `Finding::code()` with no wildcard arm, one `safix::check::<snake_case>` code per variant (design D2). Verify with `cargo test -p safix-core --lib check::codes`, unit test `every_finding_code_is_under_the_check_namespace_distinct_and_not_a_refusal_code`, which compares against `error::Code::ALL`.
  Done in `crates/safix-core/src/check/codes.rs`. `cargo test -p safix-core --lib -- check::codes rotate::tests` passed, 3 tests, on a copy under /tmp with the in-progress `fuzzing` module (another change's) removed, because the shared tree's `cfg(test)` build did not compile there.
- [x] 1.2 Severity drill for 1.1: give two variants the same code and confirm the 1.1 test goes red; spell one `safix::recipient_drift` and confirm it goes red on the refusal-namespace assertion; restore.
  Observed red both ways: `PolicyDiffers` spelled `policy_missing` failed with "two findings share one code" (17 against 18); `RecipientDrift` spelled `safix::recipient_drift` failed earlier than planned, on the namespace assertion ("is not a snake-case name under safix::check::"), which subsumes the refusal-namespace one. Restored; `cmp` against the shared tree confirmed.
- [x] 1.3 Factor `rotate::plan(workspace, only) -> Result<Plan>` out of `rotate::all` (`crates/safix-core/src/rotate.rs:142-214`), keeping the cycle refusal inside `plan`, and make `all` execute a `Plan` (design D9). Verify that `cargo test -p safix --test rotation` passes unchanged and that a new unit test `the_plan_orders_a_cascade_as_the_generator_plan_does` passes under `cargo test -p safix-core --lib rotate`.
  Implemented; the unit tests `the_plan_orders_a_cascade_as_the_generator_plan_does` and `typed_entries_alone_run_nothing` passed. The whole `rotation` suite, the two minting tests among it, ran in `safix-integration`, which passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).

## 2. Command plumbing: the flag, the sink and the refusal document

- [x] 2.1 Add `serde = { workspace = true, features = ["derive"] }` to `crates/safix/Cargo.toml`, with the comment design D10 gives. Verify that `Cargo.lock` gains no `[[package]]` entry (`git diff --stat Cargo.lock` shows only the `safix` dependency list) and that `nix build .#checks.x86_64-linux.safix-rs-deny` passes.
  Added; serde with derive was already in the lock through safix-core, so no new package. `safix-rs-deny` passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 2.2 Create `crates/safix/src/json/mod.rs` with the envelope (`schema`, `safixVersion`, `ok`), the document writer (one compact line to standard output), and `JsonTerminal`, whose `write` and `write_output` both go to standard error (design D3, D5). Verify with `cargo test -p safix --bin safix json::tests::the_envelope_serializes_in_camel_case`.
  `cargo test -p safix --bin safix`: 122 passed.
- [x] 2.3 In `crates/safix/src/main.rs`, scan the verb's own arguments for `--json` before dispatch, record it in a `OnceLock`, and strip it before the verb parses; on the refusal path in `main`, write a `refusal/1` document to standard output after `reporter::report` when the flag was present (design D6, D7). Refuse `--json` with `safix::usage` in every verb that defines no report. Verify with `cargo test -p safix --bin safix` and with the 2.5 tests.
  Done in `run()` through `grammar::JSON`; a verb whose grammar does not table `--json` is refused there before it runs. Unit and 2.5 tests green.
- [x] 2.4 Write `schema/refusal.schema.json` (`code` pattern `^safix::[a-z0-9_]+$`, `message`, `help`, `causes`).
- [x] 2.5 Create `crates/safix/tests/json_output.rs` with these tests, each asserting that standard output is exactly one document, that standard error matches the run without `--json` byte for byte under `SAFIX_ERROR_FORMAT=plain`, and that the exit status is unchanged:
  - `a_refusal_under_json_is_one_refusal_document`: `check --json nobody` yields `safix::unknown_user`. (Changed from "outside a repository": git there refuses as `safix::git_command_failed`, not `safix::not_a_repository`, which is a library inconsistency outside this change; the spec scenario was changed to match.)
  - `a_usage_error_under_json_is_a_refusal_document`.
  - `a_verb_without_a_report_refuses_json`: `get --json`, with nothing decrypted.
  - `a_cause_chain_carries_its_codes`: an unreadable raw age header yields `safix::recipients_unreadable` with cause `safix::age_header_unreadable`.

  Verify with `cargo test -p safix --test json_output refusal`.
  All four green under `cargo test -p safix --test json_output`. The cause-chain test first found that a boxed cause (`Box<Error>`) was not downcast; `RefusalDocument::of` now reads both.
- [x] 2.6 Register `checks.safix-json-refusal`, `checks.safix-json-usage` and `checks.safix-json-no-report` in `modules/flake/checks/cli.nix`, with the neighbouring comment style. Verify by running `nix build` on all three.
  Registered in `modules/flake/checks/json.nix` instead (design D17), with `safix-json-causes` beside them. All four passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 2.7 Severity drill for 2.3: write the refusal document to standard error instead, and confirm `checks.safix-json-refusal` goes red on the stdout assertion. Skip the standard-error rendering under `--json`, and confirm it goes red on the byte comparison. Restore both.
  Both observed red at cargo level in `a_refusal_under_json_is_one_refusal_document` and restored. Both went red on the byte comparison of standard error (`json_output.rs:112`), which runs first; the document moved to stderr would also fail the stdout read after it.

## 3. The schema registry and the `schema` verb

- [x] 3.1 Create `crates/safix/src/json/schemas.rs`, the `include_str!` registry over `schema/`, and the `schema` verb in the `VERBS` table and `usage::SCAFFOLD`. Add `Refusal::UnknownSchema { name }` with code `safix::unknown_schema` (design D10). Add a unit test `the_registry_names_every_file_under_schema` that reads `schema/` through `CARGO_MANIFEST_DIR`. Verify with `cargo test -p safix --bin safix json::schemas`.
  Green. The verb's grammar entry is `grammar::SCHEMA`, placed before `install`.
- [x] 3.2 Admit `schema/*.json` in the crane source filter in `modules/flake/rust.nix`. Verify that `nix build .#checks.x86_64-linux.safix-rs-test` compiles the `include_str!` paths.
  `safix-rs-test` passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 3.3 Add `schema_prints_a_committed_file_verbatim_without_a_repository`, `schema_lists_every_name` and `an_unknown_schema_is_refused_naming_the_known_ones` to `crates/safix/tests/json_output.rs`. Run them with an empty `PATH` apart from the binary, so that no `nix` is reachable. Register them as `checks.safix-schema-verb` and `checks.safix-schema-unknown`. Verify with `cargo test -p safix --test json_output schema` and `nix build` of both checks.
  Registered in `modules/flake/checks/json.nix` (design D17) as `safix-schema-verb`, `safix-schema-listing` and `safix-schema-unknown`; all three passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 3.4 Severity drill for 3.1: add an unregistered `schema/extra.schema.json`, and confirm `the_registry_names_every_file_under_schema` goes red. Remove it.
  Observed red at `schemas.rs:74` ("schema/ and the registry disagree"); removed.
- [x] 3.5 Add `safix::unknown_schema` to `docs/reference/refusals.md`. Add `schema` to the subcommand table and a `## schema` section in `docs/reference/cli.md`. Verify by reading both against the `safix-cli` delta requirement "`schema` joins the closed subcommand set".
  Done; refusals.md gained a "The command line" section listing every command-level code. Read against the delta.

## 4. `check --json` and `check --explain`

- [x] 4.1 Factor the remedy command lines out of `crates/safix/src/render.rs` (`mint_command` and each `push_*` remedy) into functions the prose and the wire type both call. Verify that `cargo test -p safix --bin safix render` passes unchanged.
  Done as `render::remedies`, which reads the remedy lines off the paragraph the prose prints (design D16) instead of splitting every renderer. Render tests pass unchanged.
- [x] 4.2 Add the `check/1` wire types in `crates/safix/src/json/check.rs`, one per variant. Add the wildcard arm emitting the generic shape (design D2, D4), and the unit test `every_finding_variant_has_a_wire_shape`, which builds one of every variant, compares the codes against `FindingCode::ALL`, and writes the document to `$SAFIX_JSON_CORPUS` when set. Verify with `cargo test -p safix --bin safix json::check`.
- [x] 4.3 Implement `explain` in `crates/safix/src/json/explain.rs` per design D8: join by definition record and stamp record path, take `staleSince` from the producing generator, and read contract fields per D13. Render it as the `--explain` prose in `render.rs` under a header stating that `present` means the structure holds a key and that nothing was decrypted. Refuse `--explain --json` with `safix::usage`. Verify with `cargo test -p safix --bin safix json::explain` and these unit tests:
  - `a_shared_due_entry_is_due_on_every_carrier`
  - `a_valueless_generated_entry_has_its_generator`
  - `stale_dependencies_mark_every_output_of_the_generator`
- [x] 4.4 Wire `check --json` and `check --explain` in `check_command` (`crates/safix/src/main.rs:633-655`), passing `JsonTerminal` under `--json`. Write `schema/check.schema.json` with one `$defs` entry per code plus `unknownFinding` (design D4) and the `entries` items.
  `check::run` takes no progress sink, so nothing needed redirecting. `json/context.rs` reads the declaration source from `Workspace::declaration_source()`, the profile from `Workspace::profile()`, and each entry's `required`, `description`, `variable` and `scopes` from `Workspace::contract()`, matching a placement by its key in `default` or by its `placement` elsewhere. Held by `list_json_reports_the_declaration_file_profile_and_contract` and `check_json_reports_the_declaration_file_profile_and_contract` in `json_output.rs` (a `safix.toml` repository, `--profile production`, an optional entry with a default, a description, a `variable` override and a scope; the declared default is asserted absent from both streams); both green under `cargo test -p safix --test json_output`.
  Drill observed at cargo level: returning `"default"` from `context::profile` and passing it to the contract lookup turned both tests red on the profile assertion (`json_output.rs:463`, `"default"` against `"production"`); restored, `cmp` against the shared tree confirmed. Registered as `safix-list-json-contract` and `safix-check-json-contract` in `json.nix`, whose `nix build` waits on the integrated tree.
- [x] 4.5 Add these tests to `crates/safix/tests/json_output.rs`, each asserting the document and the exit status against the prose run of the same fixture:
  - `check_json_reports_findings_with_codes_and_fails`
  - `check_json_notes_alone_are_ok`
  - `check_json_flag_position_is_irrelevant`
  - `check_explain_matches_the_findings`
  - `check_explain_needs_no_identity`, with no identity in the environment
  - `check_explain_and_json_together_are_refused`

  Register them as checks `safix-check-json`, `safix-check-json-notes`, `safix-check-explain` and `safix-check-explain-refusals`. Verify with `cargo test -p safix --test json_output check_` and `nix build` of the four.
  Registered in `json.nix` as `safix-check-json`, `safix-check-json-notes`, `safix-check-json-position`, `safix-check-explain`, `safix-check-explain-no-identity` and `safix-check-explain-json` (the refusal of `--explain` with `--json`); all passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 4.6 Severity drills for 4.2–4.5:
  - Make `fails` constant true in the wire type, and confirm `safix-check-json-notes` goes red.
  - Join the explanation by `(user, name)` instead of record path, and confirm `a_shared_due_entry_is_due_on_every_carrier` goes red.
  - Drop one variant from `every_finding_variant_has_a_wire_shape`, and confirm it goes red on the `ALL` comparison.

  Restore all three.
  All three observed red at cargo level and restored: `check_json_notes_alone_are_ok` on `findings[0].fails` (`json_output.rs:330`); `a_shared_due_entry_is_due_on_every_carrier` with the due mark looked up by name instead of the stamp record; `every_finding_variant_has_a_wire_shape` on the `ALL` comparison with `PolicyDiffers` dropped.
- [x] 4.7 In the `## check` section of `docs/reference/cli.md` (`:232-273`), add `--json` and `--explain`, the exit rule shared by the two modes, and the meaning of `present`. Verify by reading the section against the `safix-cli` delta scenarios for `--explain`.

## 5. `list --json`

- [x] 5.1 Add the `list/1` wire type: per entry `name`, `origin`, `shared`, `generator` (`{ description }` or null), `key`, `file`, `created` and `updated` (integer seconds or null), `rotation` (`{ policy, state, seconds }`, where `state` is `none`, `remaining` or `due`), and D13's contract fields. Also `user`, `declaration` and `profile`. Wire it into `list` (`crates/safix/src/main.rs:346-387`), and emit `entries: []` where the prose prints "holds no secret". Write `schema/list.schema.json`. Verify with `cargo test -p safix --bin safix json::list`.
- [x] 5.2 Add `list_json_matches_the_table` (every row of the prose table has an entry with the same cells) and `list_json_of_nobody_is_an_empty_array`. Register them as `checks.safix-list-json`. Verify with `cargo test -p safix --test json_output list_` and `nix build`.
  Registered as `safix-list-json` and `safix-list-json-empty`, beside `safix-list-json-contract`; all passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 5.3 In the `## list` section of `docs/reference/cli.md`, add `--json`, and state that dates are seconds since the epoch from the per-value record. Verify by reading.

## 6. `audit --json` and `sync --json`

- [x] 6.1 Add the `audit/1` wire types per design D15 for the five targets. Map each outcome through `as_str()` with spaces as underscores, carry `fails` from each outcome's predicate, and give refusals as `{ code, message }`. Wire them into `audit_command` (`crates/safix/src/main.rs:818-838`), passing `JsonTerminal`. Write `schema/audit.schema.json`. Verify with `cargo test -p safix --bin safix json::audit`.
  `audit::run` takes no progress sink; nothing to redirect.
- [x] 6.2 Add the `sync/1` wire types per design D15, with the `clan` target's `transfer` and `converge` arrays. Wire them into `sync_command` (`crates/safix/src/main.rs:845-905`), passing `JsonTerminal` to every `run`. Write `schema/sync.schema.json`. Verify with `cargo test -p safix --bin safix json::sync`.
- [x] 6.3 Add these tests to `crates/safix/tests/json_output.rs` against the clan fixture `crates/safix/tests/audit.rs` already drives:
  - `audit_json_reports_divergence_and_lingering`, where lingering alone exits zero
  - `audit_json_names_diverged_fields_without_contents`, on the keepassxc fixture
  - `sync_json_reports_each_mapping_and_its_outcome`, where a conflict fails and the exit status is non-zero

  Register them as `checks.safix-audit-json` and `checks.safix-sync-json`. Verify with `cargo test -p safix --test json_output audit_` and `cargo test -p safix --test json_output sync_`, and `nix build` both.
  `safix-audit-json`, `safix-audit-json-fields` and `safix-sync-json` passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 6.4 Severity drill for 6.1: emit `lingering` entries with `fails` true and fold them into `ok`, and confirm `checks.safix-audit-json` goes red on the exit-status comparison. Restore.
  Observed at cargo level: folding lingering into `ok` turned `audit_json_reports_divergence_and_lingering` red on its `ok` assertion (`json_output.rs:486`), the lingering-alone case. Restored.
- [x] 6.5 In the `## audit` and `## sync` sections of `docs/reference/cli.md`, add `--json` and the statement that a refusal part-way through `sync` reports the refusal alone, in both modes. Verify by reading.

## 7. `rotate --due --dry-run`

- [x] 7.1 Add `--dry-run` to `rotate_command` (`crates/safix/src/main.rs:1247-1297`): it accepts `--json`, refuses `--yes`, `--allow-disk-staging` and a named entry with `safix::usage`, and refuses `--json` without `--dry-run`. Add the prose rendering of a `Plan` and the `rotate-due/1` wire type (design D9). Write `schema/rotate-due.schema.json`. Verify with `cargo test -p safix --bin safix json::rotate`.
- [x] 7.2 Add these tests to `crates/safix/tests/json_output.rs`:
  - `a_dry_run_lists_the_order_a_rotation_takes`: compare the listing with the generators a following `rotate --due --yes` commits, in order.
  - `a_dry_run_writes_nothing`: compare `git status --porcelain` and `git rev-parse HEAD` before and after, and check that no `.safix-` staging directory exists.
  - `rotate_json_without_dry_run_is_refused`.

  Register them as `checks.safix-rotate-dry-run` and `checks.safix-rotate-dry-run-inert`. Verify with `cargo test -p safix --test json_output dry_run` and `nix build` both.
  `safix-rotate-dry-run`, `safix-rotate-dry-run-inert` and `safix-rotate-dry-run-refusals` passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`), the minting run of the first among them.
- [x] 7.3 Severity drill for 7.1: in the dry run, order the listing by discovery instead of by the plan, and confirm `checks.safix-rotate-dry-run` goes red. Call `rotate::all` instead of rendering the plan, and confirm `checks.safix-rotate-dry-run-inert` goes red. Restore both.
  First half observed at cargo level: reversing each run's order turned `a_dry_run_lists_the_order_a_rotation_takes` red on the `runs` assertion (`json_output.rs:648`), before the minting run.
  Second half observed with `nix build` of `safix-rotate-dry-run-inert` on a copy of the tree, restored and compared with `diff -r` afterwards: the dry run calling `rotate::all` with `assume_yes` turned `a_dry_run_writes_nothing` red at `json_output.rs:838` with "a dry run committed" (`logs/drill-integration-A-20261213-014752.log`).
- [x] 7.4 In the `## rotate` section of `docs/reference/cli.md` (`:546-571`), add `--dry-run` and `--json`, and update `docs/guides/rotating-secrets.md` with a dry-run step. Verify by reading both against the `safix-cli` delta requirement for `--dry-run`.
  Done; read against the delta.

## 8. migrate schemas

- [x] 8.1 Write `schema/migrate-receipt.schema.json` and `schema/migration-plan.schema.json` from `docs/reference/migration-plan.md`, with `version` pinned to `const: 1` (design D14). In the `migrate` tests, copy each published receipt and each plan fixture into `$SAFIX_JSON_CORPUS/migrate-receipt/` and `$SAFIX_JSON_CORPUS/migration-plan/` when the variable is set. Verify with `cargo test -p safix --test migrate`.
  Copied on drop of a migration that published a receipt, so only accepted plans are offered. `cargo test -p safix --test migrate` 20/20 with the pinned nixpkgs `age` on the path; the host's `age` fails one existing hybrid-recipient test unrelated to this change.
- [x] 8.2 State in `docs/reference/migration-plan.md` that both shapes are published as schemas and printed by `safix schema migrate-receipt` and `safix schema migration-plan`. Verify by reading.
  Done.

## 9. The binding check

- [x] 9.1 Add `Report::json()` to `crates/safix/tests/harness/mod.rs`. It parses standard output as exactly one document and, when `SAFIX_JSON_CORPUS` is set, writes it to `<schema name>/<test>-<n>.json`. Make the 4.2 unit test write `finding-codes.txt`. Verify with `cargo test -p safix --test harness_check`.
  Added as `Run::json()`, the harness's run type.
- [x] 9.2 In `modules/flake/rust.nix`, set `SAFIX_JSON_CORPUS` in `safix-integration`'s check phase and install the directory at `$out/share/safix/json-corpus`. Verify that `nix build .#checks.x86_64-linux.safix-integration` leaves the directory with one subdirectory per report schema.
  `safix-json-schemas` reads `share/safix/json-corpus` from `safix-integration` and fails on any committed schema without a corpus directory of documents; it passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`), and the 9.4 drill that removed the `sync` writes turned it red on exactly that.
- [x] 9.3 Create `modules/flake/checks/json.nix` with `checks.safix-json-schemas`, implementing steps 1–4 of design D11 with `check-jsonschema` and `jq` from the pinned nixpkgs. The header comment states what the check proves and lists the drills, as `cli.nix` does. Verify with `nix build .#checks.x86_64-linux.safix-json-schemas`.
  It passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`). The header now lists the drills of 9.4, 7.3 and 10.2 as observed.
- [x] 9.4 Perform the four severity drills design D11 lists and confirm `checks.safix-json-schemas` goes red on each:
  - rename a `RecipientDrift` field
  - delete the `rotation_due` schema entry
  - remove the `sync` corpus writes
  - drop a variant from the unit test, which turns that test red first

  Restore all four.
  All four observed with `nix build` on a copy of the tree, restored and compared with `diff -r` afterwards.
  `extra` written `extras` in the wire entry: the `unit-every-finding` document's `recipient_drift` finding "is not valid under any of the given schemas" (`logs/drill-machine-readable-output-4-20261213-042309.log`).
  The `rotationDue` definition and its reference deleted from `schema/check.schema.json` (the check built over the committed corpus with a `schemas` override): every `rotation_due` finding failed validation, the best match naming `generator`, `name`, `overdueSeconds`, `policy` and `user` as unexpected (`logs/drill-machine-readable-output-5-20261213-042548.log`).
  The two corpus writers skipping the `sync` stem: "the suite emitted no sync document" (`logs/drill-machine-readable-output-7-20261213-044231.log`).
  `Finding::PolicyDiffers` dropped from `every_variant()`: `every_finding_variant_has_a_wire_shape` went red at `check.rs:405` with "the variants built here are not the library's, in its order", so the suite stops before the corpus is checked (`logs/drill-unit-1-20261213-013136.log`).

## 10. No value in any report

- [x] 10.1 Add `no_document_carries_a_value` to `crates/safix/tests/json_output.rs` per design D12. It covers every `--json` form, `check --explain`, `rotate --due --dry-run` with and without `--json`, and a refused `get --json`. For each canary it asserts on both streams that the canary, its `sha256sum` hex and its `base64` are absent. Register it as `checks.safix-json-value-free`. Verify with `cargo test -p safix --test json_output no_document_carries_a_value` and `nix build`.
  `safix-json-value-free` passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 10.2 Severity drill for 10.1: put the value `get` would print into the `list` wire entry, and confirm `checks.safix-json-value-free` goes red on the canary assertion. Put the sync agreement line into the `sync` wire entry, and confirm it goes red on the digest assertion. Restore both.
  First half observed at cargo level: writing each held value to standard error from `list --json` turned `no_document_carries_a_value` red on the canary assertion for `list --json alice`; restored.
  For the second half the test now also bootstraps a `two-way` keepassxc mapping with `sync keepassxc --json`, which records the agreement in the database and must report the mapping `updated` with neither the value, its SHA-256 nor its base64 on either stream. It passed in `safix-integration` built over the shared tree in `logs/drill-machine-readable-output-5-20261213-042548.log`. Observed red with `nix build` on a copy of the tree, restored and compared with `diff -r` afterwards: the pushed mapping reporting its agreement line as a written field turned `safix-json-value-free` red with "a two-way sync carries \"ae11486f…\"", the document listing `"fields":["safix-sync-v1 ae11486f…"]` (`logs/drill-group-D-20261213-044504.log`).

## 11. Reference page and integration

- [x] 11.1 Write `docs/reference/json-output.md`, linked from `docs/reference/cli.md` `## What this page is for`. It covers the envelope, the stable and informational fields, the major-version rule, how to treat an unknown finding code, the stream rule, the refusal document, what a report exposes by design, and that `present` is a structural claim. Verify by reading it against every requirement of the `machine-readable-output` delta.
  Done, also linked from `docs/index.md`. Read against the delta.
- [x] 11.2 Run `cargo test -p safix-core` and `cargo test -p safix`. Then `nix build` `.#checks.x86_64-linux.safix-integration`, `.#checks.x86_64-linux.safix-json-schemas`, `.#checks.x86_64-linux.safix-cli`, `.#checks.x86_64-linux.safix-rs-deny`, and every `cli.nix` entry added in groups 2–7 and 10. Record the results in the commit message.
  Every named check, and every `json.nix` entry, passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 11.3 Run `openspec validate machine-readable-output --strict` and confirm it passes.
  "Change 'machine-readable-output' is valid". To be re-run after the nix-dependent tasks close.
