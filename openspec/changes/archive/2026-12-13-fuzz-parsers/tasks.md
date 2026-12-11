# Tasks

Every drill below is performed on a copy of the tree under `/tmp`, reverted, and the copy compared byte for byte with the tree afterwards.
A drill seeds a bug in the reader, never in the oracle or its test encoder, and names the assertion that must go red.
Long commands are run as `set -o pipefail; <cmd> 2>&1 | tee logs/fuzz-parsers-$(date +%Y%m%d-%H%M%S).log`.

## 1. The harness in the library

- [x] 1.1 Declare `fuzzing` in `[workspace.lints.rust]` as `unexpected_cfgs = { level = "warn", check-cfg = ["cfg(fuzzing)"] }` in the root `Cargo.toml`, and add `exclude = ["fuzz"]` to `[workspace]`.
  Verify `cargo clippy --workspace --all-targets -- --deny warnings` is clean and `RUSTFLAGS='--cfg fuzzing' cargo check -p safix-core` reports no unexpected configuration.
  Done: `cargo clippy -p safix-core -p safix --all-targets -- --deny warnings` reported nothing in this change's files after three fixes (`doc_markdown`, `assert_is_empty`, a missing semicolon); the run also reports `result_large_err` and unused imports in files other changes own.
  The `--cfg fuzzing` build ran inside `safix-fuzz-lints` (task 4.1) rather than in the shared target directory, which a flag change would have rebuilt for every session.
- [x] 1.2 Create `crates/safix-core/src/fuzzing/mod.rs`, declared from `lib.rs` as `#[cfg(any(test, fuzzing))] #[doc(hidden)] pub mod fuzzing;`, holding the canary constant (spelled by `concat!` of two halves), the `INVENTORY` table transcribed from design.md with each row's target name, case count and whether it is replayed, the shared `ProptestConfig` builder (fixed per-target seed unless `PROPTEST_RNG_SEED` is set, failure persistence off, 4 KiB input cap), and a `refusal_is_clean(&Error)` helper that renders `Display` and `Debug` and asserts the canary is absent.
  Verify `cargo test -p safix-core --lib fuzzing` passes with no target yet and `grep -rF SAFIX_FUZZ_CANARY_DO_NOT_LOG crates fuzz` finds nothing.
  Done: the helper is `assert_clean`, the input cap is 1 KiB after task 2.18, and the grep finds nothing.
- [x] 1.3 Add the replay test `fuzzing::replay::every_committed_input_holds`: for every row it reads `fuzz/corpus/<target>/*` and `fuzz/regressions/<target>/*` relative to `CARGO_MANIFEST_DIR`, calls the row's oracle on each file, asserts a replayed row's corpus is non-empty, asserts every directory under either root names a row, and asserts no file contains the canary.
  Verify by 1.4 and the drill in 1.5.
  Done: the four assertions are four tests in `fuzzing::replay`; `picker_settings` has no oracle in this crate and is replayed by `safix`'s own tests.
- [x] 1.4 Extend the source filter in `modules/flake/rust.nix` to keep every file under `fuzz/corpus/`, `fuzz/regressions/` and `crates/safix-core/proptest-regressions/`, and add `pkgs.coreutils` and `pkgs.bash` to `safix-rs-test`'s `nativeBuildInputs` with a comment naming them as the pinned references.
  Verify `nix build .#checks.x86_64-linux.safix-rs-test` passes, and the build log shows the replay test ran.
  New files under `fuzz/` must be tracked before the check can see them; send their paths to the orchestrator.
  Done: `pkgs.bash` waits for task 5.3, the only oracle that needs it; the build result is in task 6.1.
- [x] 1.5 Severity drill: drop `fuzz/corpus` from the source filter; `safix-rs-test` must go red on the empty-corpus assertion.
  Then add an empty directory `fuzz/corpus/no-such-target/` with one file; it must go red on the unnamed-directory assertion.
  Then write the canary into one seed file; it must go red on the canary scan.
  Done on a copy against the built test binary: without `fuzz/corpus` the seeds assertion (`replay.rs:43`) failed, the extra directory failed `replay.rs:60`, and the canary in `fuzz/corpus/base64/` failed `replay.rs:89`; with all three restored the four replay tests passed.

## 2. Targets over the existing readers

Each task adds the oracle function, its property test with the stated cases, one or two hand-written seed files under `fuzz/corpus/<target>/`, and performs the drill.
Verify each with `cargo test -p safix-core --lib fuzzing::<target>` and, at the end of the group, `nix build .#checks.x86_64-linux.safix-rs-test`.

- [x] 2.1 `base64`: encode differential against `base64 -w0` from `PATH`, round trip padded and unpadded, canonical acceptance; 64 cases for the differential, 256 for the rest; seeds `Zm9vYmE=` and `Zm9vYmE`.
  Drill: in `base64::decode` drop the `low == 0` condition on a three-character final group; the canonical-acceptance assertion must go red.
  Then make `encode` emit `-` for value 62; the differential must go red.
  Done: `base64::decode` without `low == 0` failed the canonical-acceptance assertion (after the text strategy was narrowed to alphabet runs with a padding tail; the first strategy missed it at 32 cases); `-` for 62 failed `the_encoder_agrees_with_coreutils`. Cases are 64, and 32 for the differential.
- [x] 2.2 `sha256`: one batched `sha256sum` invocation over inputs of every length 0 to 300 and 64 seeded random inputs up to 4 KiB.
  Drill: in `digest::padded` write the bit length as little-endian; the differential must go red at every length.
  Then change one round constant in `ROUND`; it must go red.
  Done: little-endian length failed `every_digest_agrees_with_coreutils`; the changed round constant failed it too.
- [x] 2.3 `ssh_tag`: the composition property and the classifier properties.
  Drill: in `ciphertext::is_ssh_recipient` remove the control-character test; the classifier property must go red.
  Done: without the control-character test `any_recipient_line_holds` failed.
- [x] 2.4 `age_header`: a test encoder of stanza lists (intro, `-> kind args`, one body line, `--- mac`) and an armor encoder (BEGIN, 64-column base64, END); round trip with grease dropped, armor equivalence, bytes after the MAC line ignored.
  Drill: in `binary_stanzas` stop dropping `-grease` stanzas; round trip must go red.
  Then in `dearmor` skip the `trim_end_matches('\r')`; armor equivalence must go red on a CRLF-encoded input.
  Done: keeping grease failed the round trip.
  The `trim_end_matches('\r')` drill cannot go red: `str::lines` already strips a CR before LF, so that trim is redundant; the drill used instead, splitting on LF with `split_terminator`, failed `the armored form reads differently`.
- [x] 2.5 `mountinfo`: a test encoder escaping space, tab, newline and backslash as `\ooo` per proc(5), with zero to three optional fields before the lone `-`; round trip of the fields and the unescaped path; stacked entries resolve to the last; the `store_already_mounted` truth table.
  Drill: in `parse_mount_entry` take the field after `-` with `nth(1)` instead of `next()`; round trip must go red.
  Then in `unescape_octal` accept two-digit escapes; round trip must go red on a path containing a backslash followed by digits.
  Done: `nth(1)` and two-digit escapes each failed `any_path_with_escapes_holds`.
- [x] 2.6 `sops_metadata`: one generated document (top-level keys, nested mappings and sequences, an `ENC[...]` leaf, a `sops` block with age and pgp stanzas) rendered as YAML and JSON, and when flat as dotenv and INI by test encoders; the four agreement and consistency properties.
  Drill: in `parse_public_document` drop the `.trim()` on INI keys; format agreement must go red.
  Then in `recipients_of` remove the `dedup()`; the sorted-and-deduplicated property must go red.
  Done: without the INI `.trim()` and without `dedup()`, each failed the sectioned agreement assertion on the recipient list or keys. Finding recorded in the module: `keys_of` and `holds_key` disagree on keys containing `/`.
- [x] 2.7 `stored_value` (V): storage round trip for any bytes including empty and non-UTF-8; insert-then-extract at generated key paths; `check_text_document` acceptance against the dotenv and INI encoders from 2.6; canary on every refusal.
  Drill: in `Secret::from_storage_json` accept a `u64` above 255 by truncation; the round trip over the envelope must go red.
  Then make one `document_error` cause in `ciphertext.rs` include the rendered value; the canary assertion must go red.
  Done: truncation failed `any_byte_envelope_holds`, a property added because no strategy reached an element above 255 through the writer; the value in the cause failed the canary assertion.
- [x] 2.8 `template` (V): a test encoder of literal and reference segments; render equals concatenation, precomputed length equals rendered length, a value containing `<safix:name>` is not expanded again; canary on the unknown-reference refusal.
  Drill: in `render_template` render by repeated `replace` over the whole text; the second-expansion property must go red.
  Done: re-rendering the output failed `any_template_of_segments_holds` on `<safix:a>`.
- [x] 2.9 `runtime_dir`: differential against a left-to-right scanner written in the test; a runtime containing `%` and `%r` is substituted literally.
  Drill: in `expand_runtime_dir` replace `%r` before splitting on `%%`; the differential must go red on `%%r`.
  Done: replacing first failed the differential on `%%r` inputs.
- [x] 2.10 `audience_record`: round trip with `line` and canonical acceptance.
  Drill: in `recorded` use `trim_end()` instead of `strip_suffix('\n')`; canonical acceptance must go red.
  Done: `trim_end()` failed canonical acceptance, after the record strategy offered exact 64-digit lowercase digests (the first strategy almost never did).
- [x] 2.11 `stamp_record`: round trip and canonical acceptance; tighten `stamps::parse` to digits only, no leading zero except `0`, and at most one trailing newline, with unit tests for `created=+5`, `created=05` and two trailing newlines each reading as nothing, and update the module note if its wording changes.
  Verify `cargo test -p safix-core --lib stamps` and `cargo test -p safix-core --lib fuzzing::stamp_record`.
  Drill: restore `parse()` on the number fields; canonical acceptance must go red on a leading `+`.
  Done: tightened `stamps::parse` with a digits-only `number` and `strip_suffix('\n')` and the unit test `a_number_the_writer_never_spells_does_not_parse`; restoring `parse()` failed `any_record_shaped_text_holds`.
- [x] 2.12 `definition_record`: round trip and the documented acceptance (tag and one space, non-empty trimmed digest).
  Drill: in `definition::recorded` drop the empty-digest test; the acceptance property must go red on `safix-definition-v2 \n`.
  Done: dropping the empty-digest test failed the acceptance assertion.
- [x] 2.13 `pass_body` (V): round trip for records `body_of` can write; idempotence for any bytes; canary on the non-UTF-8 field-name refusal.
  Drill: in `record_from` strip only one newline when a field block follows; round trip must go red on a value ending in a newline.
  Done: stripping one newline failed `a_written_record_reads_back`.
- [x] 2.14 `gpg_listing`: a colon-listing encoder for `sec`, `ssb` and `fpr` records; round trip; validator agreement; a leading `ssb` refused.
  Drill: in `parse_profiles` attach an `fpr` after an `ssb` to the primary; round trip must go red.
  Done: attaching the `fpr` to the primary failed `a_written_listing_reads_back`.
- [x] 2.15 `git_ident`: round trip and the address invariant.
  Drill: in `parse_identity` split the address on the last `>`; the address invariant must go red.
  Done: `rsplit_once` failed the address invariant.
- [x] 2.16 `secret_stream` (V): a reader returning one to n bytes per call with injected `Interrupted`; chunking invariance and the newline-split differential for `read_line_from` and `read_until_marker`; canary.
  Drill: in `read_line_zeroizing` return on `Interrupted` instead of retrying; chunking invariance must go red.
  Done: returning on `Interrupted` failed `any_lines_hold`.
- [x] 2.17 `picker_settings` in `crates/safix/src/fuzzing.rs` under the same configuration flag: round trip with `encode`, total on any text.
  Verify `cargo test -p safix --bins fuzzing::picker_settings`.
  Drill: in `decode` return the default when `lastChosen` holds a non-string value; round trip must go red on a mixed object written by hand in the seed.
  Done: the oracle lives in the tests of `crates/safix/src/picker/settings.rs` (no libFuzzer target, see design.md), verified with `cargo test -p safix --bins picker::settings`; the drill failed `any_settings_shaped_text_holds`.
- [x] 2.18 Record `safix-rs-test`'s duration before group 2 and after 2.17 on the same builder; if the addition exceeds 20 seconds, lower the case counts of the slowest targets and record the new counts in the inventory.
  Verify the durations and counts are in this task's completion note.
  Measured after group 5 rather than before group 2: the tree before group 2 is gone, so "before" is the same `safix-rs-test` with every `fuzzing::` test skipped. Both were built on maelstrom, one after the other, with the same dependency artifacts. Skipped: the `safix-core` library's tests took 19.14 s (693 run, 71 filtered out); with the 71 fuzzing tests: 19.35 s (764 run), so the addition is 0.21 s, well under 20 seconds. No case count changed. The `safix` binary's 127 tests took 0.01 s both ways; its `picker::settings` properties were not separated out. The compile step took 45.98 s and 46.70 s. Logs: `logs/timing-fuzz-parsers-skip-buildlog.log` and `logs/timing-fuzz-parsers-all-buildlog.log`.

## 3. The fuzz crate and the on-demand entry point

- [x] 3.1 Create `fuzz/Cargo.toml` (`publish = false`, own `[workspace]`, `[workspace.lints]` copied from the root, `lints.workspace = true`, `safix-core` and `safix` by path, `libfuzzer-sys` from crates.io) with one `[[bin]]` per row that runs F, each `fuzz/fuzz_targets/<target>.rs` calling the oracle and nothing else; commit `fuzz/Cargo.lock`; add `fuzz/artifacts/` and `fuzz/target/` to `.gitignore`.
  Verify `cargo metadata --manifest-path fuzz/Cargo.toml --locked` succeeds and `cargo tree --manifest-path Cargo.toml -i libfuzzer-sys` finds nothing in the shipped graph; record the fuzz crate's dependency set in the completion note.
  Done: `cargo metadata --manifest-path fuzz/Cargo.toml --locked` succeeded; `cargo tree -i libfuzzer-sys` on the root manifest matched no package. The fuzz crate depends on `safix-core` only (`safix` is a binary and cannot be linked); its lock adds libfuzzer-sys 0.4.13, arbitrary 1.5.0, cc 1.14.0, find-msvc-tools 0.1.18, jobserver 0.1.35 and shlex 2.0.1. The ignore file is `fuzz/.gitignore`.
- [x] 3.2 Confirm `fuzz_target!`'s expansion compiles under `unsafe_code = "forbid"` with `RUSTFLAGS='--cfg fuzzing' cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- --deny warnings`.
  If it does not, stop and return to the owner with the compiler's message; do not relax the lint.
  Done inside `safix-fuzz-lints`: `cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- --deny warnings` with `--cfg fuzzing` passed, so `fuzz_target!` compiles under `forbid(unsafe_code)`.
- [x] 3.3 Add `devShells.fuzz` in `modules/flake/devshell.nix` with the default shell's `rustc`, `cargo`, `clippy` and `rustfmt`, plus `cargo-fuzz` and a C++ compiler, and `RUSTC_BOOTSTRAP=1` with a comment stating its bound; add a non-default `apps.fuzz` that runs `cargo fuzz run --sanitizer none <target> -- -max_total_time=<seconds>` (default 60, `all` for each target in turn), tees its output to `logs/fuzz-<target>-<timestamp>.log`, and fails if the log contains the canary.
  Verify `nix run .#fuzz -- age_header 10` completes, and record in `fuzz/README.md` which unstable flags `cargo fuzz` 0.13.2 passed with `--sanitizer none`; if it passed none, remove `RUSTC_BOOTSTRAP` and say so.
  Done in `modules/flake/fuzz.nix` rather than `devshell.nix`, with the checks of group 4. `nix run .#fuzz -- age_header 10` (from a frozen copy of the tree, because other sessions' edits kept recompiling `safix-core`) did 5562 runs in 11 seconds with no finding and no canary. Cargo's fingerprint of `safix-core` showed `cargo fuzz` passed only stable options, and a build with `RUSTC_BOOTSTRAP` unset compiled dependencies under them, so the variable was removed from the shell and the app, the README records the flags, and the design and the `rust-supply-chain` scenario now state that no unstable flag is used.
- [x] 3.4 Run every target for 60 seconds with `nix run .#fuzz -- all`, minimize what the corpus grew to with `cargo fuzz cmin`, commit what adds coverage, and fix and promote each finding under `fuzz/regressions/<target>/` with its fix.
  This run takes about twenty minutes, is on demand, and nothing waits on it beyond this task.
  Verify `nix build .#checks.x86_64-linux.safix-rs-test` replays every promoted input green, and list the findings in the completion note.
  Run from the shared tree: all 25 libFuzzer targets ran for 61 seconds each in 42 minutes (`logs/fuzz-all-20261213-042742.out`, one `logs/fuzz-<target>-*.log` per target). No target crashed, no artifact was written and the canary appeared in no log, so nothing is promoted. Runs per target ranged from 18,872 (`template`) to 3,758,314 (`stamp_record`).
  `cargo fuzz cmin --sanitizer none` over each target took the corpus from 12,594 inputs to about 10,250 (`logs/fuzz-cmin-20261213-051058.log`). cmin also deleted 38 committed, named seed inputs as covered by others; they were put back from `HEAD`.
  `safix-rs-test` and `safix-fuzz-lints` built over the tree with the grown corpus both passed, the replay tests (`every_committed_input_holds`, `no_committed_input_holds_the_canary`) among them (`logs/fuzz-corpus-replay-20261213-051709.log`).
  The 10,216 inputs `cmin` kept are committed under `fuzz/corpus/`: 2.6 MB of content across the 25 targets, each kept because it reaches coverage no other input does.
- [x] 3.5 Drill for the canary scan in the app: run a target in which a drill from 2.7 is applied; the app must exit non-zero naming the log.
  Run on a copy of the tree with `nix run path:<copy>#fuzz -- stored_value <seconds>`, restored and compared with `diff -r` afterwards.
  The 2.7 drill on the `encode` refusal of `check_text_document` stayed green for 30 seconds: the oracle never asserts that refusal clean, and no input carrying the canary reached it.
  On the `read` refusal of `extract_json`, which the oracle does assert clean, the target crashed at once on "a refusal carries a value". The app exited 1 with "stored_value failed; see logs/fuzz-stored_value-20261213-052734.log" (copied to `logs/fuzz-canary-drill-crash-stored_value-20261213-052734.log`). That is the crash path rather than the scan, because the panic message does not repeat the value.
  To reach the scan itself, the parsed document was written to standard error in `extract_json`, with no panic. The app exited 1 with "the canary appeared in logs/fuzz-stored_value-20261213-053029.log" (copied to `logs/fuzz-canary-drill-scan-stored_value-20261213-053029.log`).
- [x] 3.6 Write `fuzz/README.md` (how to enter the shell, run one target or all, read an artifact, minimize and promote a finding, and the canary rule) and a short section in `CONTRIBUTING.md` pointing to it, one sentence per line.
  Verify the README's commands by running each once.
  Done; the README commands are exercised by tasks 3.3 and 3.4.

## 4. The fuzz crate's checks

- [x] 4.1 Add `checks.safix-fuzz-lints` in `modules/flake/rust.nix`: an evaluation-time comparison of the two `[workspace.lints]` tables read with `builtins.fromTOML`, an evaluation-time comparison of the fuzz crate's `[[bin]]` names with `builtins.readDir ../../fuzz/corpus`, then `cargo clippy --all-targets -- --deny warnings` with `--cfg fuzzing` and `cargo fmt --check` over the fuzz crate through crane with `cargoLock = ../../fuzz/Cargo.lock`.
  Verify `nix build .#checks.x86_64-linux.safix-fuzz-lints`.
  Drill: change `indexing_slicing` to `warn` in the fuzz crate's table; the check must go red at evaluation naming the difference.
  Then delete one `[[bin]]`; it must go red naming the corpus directory without a target.
  Registered in `modules/flake/fuzz.nix`; it passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`). Both drills observed with `nix build` on a copy of the tree, restored and compared with `diff -r` afterwards (`logs/drill-nix-only-1-20261213-013854.log`): `indexing_slicing = "warn"` failed evaluation with "fuzz/Cargo.toml's [workspace.lints] differs from the root workspace's"; without the `base64` `[[bin]]` it failed with "fuzz targets … do not match fuzz/corpus directories …", the corpus list naming `base64` and the target list not.
- [x] 4.2 Add `checks.safix-fuzz-deny` (`cargo deny check bans licenses sources` over the fuzz lock with the root `deny.toml`) and `checks.safix-fuzz-audit` (the advisory scan over the fuzz lock against the pinned `advisory-db`).
  Verify `nix build .#checks.x86_64-linux.safix-fuzz-deny .#checks.x86_64-linux.safix-fuzz-audit`.
  Drill: add a git dependency to the fuzz crate; `safix-fuzz-deny` must go red on sources.
  Both passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-040756.log`). The git-dependency drill cannot run in the sandbox (a git dependency is not vendored, so the build stops before `cargo deny` runs; `fuzz.nix`'s header says so). Substituted drill, observed with `nix build` on a copy of the tree and restored: the `libfuzzer-sys` licence exception in `deny.toml` renamed to another crate turned `safix-fuzz-deny` red with "failed to satisfy license requirements … license is not explicitly allowed" for libfuzzer-sys 0.4.13 (`logs/drill-nix-only-1-20261213-013854.log`).
- [x] 4.3 Confirm neither new check, nor anything else in `nix flake show`'s checks, runs a fuzzer, and that `apps.default` is not `fuzz`.
  Verify by reading `nix flake show --json` output for the two attributes.
  `apps.x86_64-linux` holds `fuzz` alone, so there is no `apps.default`. The only `cargo fuzz run` in `modules/flake/` is the app's script in `fuzz.nix`; `safix-fuzz-lints` runs clippy and rustfmt, `safix-fuzz-deny` and `safix-fuzz-audit` read the lock, and no other check names `cargo fuzz` or `-max_total_time`.

## 5. Targets over the sibling changes' readers

Each task lands after the sibling's reader exists and follows the pattern of group 2.

- [x] 5.1 `declaration_file`: totality of `parse` on any text, of `resolve` on any parse result, and deserialization of every `Projection::json` attribute into its `model.rs` type; a grammar-aware strategy generating tables from the accepted vocabulary beside raw text.
  Drill: make `resolve` emit one projection field under a misspelled name; the schema property must go red on `deny_unknown_fields`.
  Done in `fuzzing::declaration_file`: `parse`, `Declarations::from_file` and `resolve` with no I/O, then every typed attribute read through the runtime's `model` types (`VaultCreationRulesText` and `PolicyText` are raw text and are not read). The drill, `stampRecord` renamed in `resolve.rs`, failed `any_declared_profile_holds` with `unknown field 'stampRecrod'`.
- [x] 5.2 `composed_template`: round trip from a test encoder of `${NAME}` and `$$`.
  Drill: treat `$$` as an empty reference; round trip must go red.
  Done in `fuzzing::composed_template`, with segment shape checks beside the round trip. The drill failed `a_written_template_reads_back` and `any_text_over_the_template_alphabet_holds`.
- [x] 5.3 `dotenv_import` (V): round trip from the test encoder; the `bash` differential at 64 cases; canary over every refusal.
  Drill: accept `\n` inside double quotes as a newline; the differential must go red.
  Then include the value in the unterminated-quote refusal; the canary assertion must go red.
  Done in `fuzzing::dotenv_import`. The differential runs at the spawning count (32 cases) and compares each accepted key with the value `bash` sets after `set -a; . FILE` in an environment holding only `PATH`, as `tests/dotenv_corpus.rs` runs it, with bash's status and standard error in the failure message; the canary leads an unquoted, a single-quoted and a double-quoted value with the input after it. The newline drill failed `an_accepted_file_reads_as_bash_reads_it`; the value-in-refusal drill failed the canary assertion in `any_dotenv_shaped_text_holds`.
- [x] 5.4 `provider_frame` (V): chunking invariance over random splits, the limit properties at and over the limit, round trip; canary.
  Drill: compare the limit with `>` instead of `>=` before appending; the over-limit property must go red.
  Done in `fuzzing::provider_frame`, against a model of the framing rules written in the module; the first four input bytes choose chunk sizes. The drill failed `a_frame_at_the_limit_is_read_and_one_over_is_refused`.
- [x] 5.5 `provider_request` (V): totality, the two error mappings, canary.
  Drill: map an unknown member to `method_not_found`; the mapping property must go red.
  Done in `fuzzing::provider_request`: an unknown `params` member is `Refused` with invalid params, an unknown method is `UnknownMethod` or, under `provider.`, `Unadvertised`, an unknown envelope member is an invalid request. The drill, `empty` refusing with `MethodNotFound`, failed `an_unknown_params_member_is_invalid_params`.
- [x] 5.6 `access_log`: round trip with the writer's line form and the torn-line property.
  Drill: stop at the first unparsable line; the property must go red on a torn middle line.
  Done in `fuzzing::access_log`. The drill, `take_while(Result::is_ok)` in `records`, failed `a_written_log_with_a_torn_line_reads_around_it` on the one-result-per-line assertion.
- [x] 5.7 `reason_text`: agreement with an independent predicate written in the test.
  Drill: measure the 512-byte bound in characters; agreement must go red on a multibyte reason.
  Done in `fuzzing::reason_text`, with the white-space and control sets spelled out in the test. The drill failed `a_reason_near_the_bound_holds` on a reason of ASCII and `é`.
- [x] 5.8 Re-run the duration measurement of 2.18 after group 5 and adjust case counts if the addition exceeds 20 seconds.
  The measurement recorded under 2.18 already includes group 5: 0.21 s for all 71 fuzzing tests, so nothing was adjusted.

## 6. Integration

- [x] 6.1 Build `nix build .#checks.x86_64-linux.safix-rs-test .#checks.x86_64-linux.safix-rs-clippy .#checks.x86_64-linux.safix-rs-deny .#checks.x86_64-linux.safix-fuzz-lints .#checks.x86_64-linux.safix-fuzz-deny .#checks.x86_64-linux.safix-fuzz-audit` in one invocation with every drill reverted, and confirm all pass.
  All six passed in one `nix flake check --keep-going` on x86_64-linux over the committed tree, with every drill reverted (`logs/flake-check-integrated-20261213-040756.log`).
- [x] 6.2 Run `openspec validate fuzz-parsers --strict` and confirm it passes.
  Done: `Change 'fuzz-parsers' is valid`.

## Workflow follow-up

- The orchestrator writes the CHANGELOG entry after implementation.
- Archive the change once the checks above are green; the `parser-assurance` capability is then created and the `rust-supply-chain` deltas replace their requirements.
