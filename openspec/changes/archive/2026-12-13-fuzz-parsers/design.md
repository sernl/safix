# Design

## Context

See proposal.md for the motivation.
What follows is the state of the code this design is built on, read on 2026-12-11.

The workspace denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects` and forbids unsafe code (`Cargo.toml`, `[workspace.lints]`).
A parser here therefore cannot panic by construction on the paths clippy sees, so "the target does not crash" is nearly vacuous; what is not covered is a parser that returns a wrong answer without failing.

`proptest` 1.11.0 is already a dev-dependency of both crates and is used in four places: `model.rs:2505` (audience join injectivity), `check.rs:1806`, `sops/document.rs:508` (drift symmetry and the empty-envelope test) and `crates/safix/src/table.rs:119`.
None of them fixes its seed, so each run of `safix-rs-test` draws new cases.
The one regression file, `crates/safix-core/proptest-regressions/model.txt`, is not in the check's source: crane's `filterCargoSources` keeps `.rs`, `.toml` and `Cargo.lock` only, so the recorded case is replayed by a local `cargo test` and never by `nix flake check`.

`safix-rs-test` runs `cargo test --lib --bins` over crane's artifacts with `git` added (`modules/flake/rust.nix`); the source filter there is `filterCargoSources` plus `tests/support/*.json`.
The pinned nixpkgs provides `rustc` 1.99.0 and `cargo-fuzz` 0.13.2, and no nightly toolchain; the flake has no rust overlay input.

secretspec keeps a separate `fuzz/` crate with its own `[workspace]` and lock file, two libFuzzer targets, one checked-in seed each, and a nightly toolchain installed by its development environment (`fuzz/README.md`, `fuzz/Cargo.toml` at `23ace6d`); its conformance runner fails any case whose output contains `SECRETSPEC_IPC_CANARY_DO_NOT_LOG` (`conformance/ipc/runner/src/main.rs:9,215`).
Nothing here is copied from it.

## Goals / Non-Goals

**Goals:**

- Every hand-written reader of untrusted bytes has a row in one inventory and an oracle that can tell a wrong answer from a right one.
- What runs on every `nix flake check` is bounded, seeded and replayable, and keeps `safix-rs-test` a small check.
- Fuzzing proper is available on demand, compiled by the pinned compiler, and its findings come back as committed inputs the every-check replay runs.
- The fuzz crate is held to the same lints and the same dependency review as the shipped crates.
- A reader that handles a value is shown not to echo it into any refusal.

**Non-Goals:**

- Fuzzing the cryptographic tools safix delegates to (sops, age, gpg, ssh-to-age); their parsers are upstream's.
- Fuzzing readers built entirely from `serde` derives over a closed type (the installer manifest, the migration journal, the 1Password and Bitwarden item shapes); the crate is the parser, and a `deny_unknown_fields` type has no hand-written branch to reach.
- Continuous fuzzing infrastructure (OSS-Fuzz, a scheduled runner); on demand is the bound this change sets.
- Memory-error detection with AddressSanitizer; with unsafe code forbidden in every crate of ours, the sanitizer would only watch dependencies.

## The inventory

This table is the first deliverable and the source the code inventory (`crates/safix-core/src/fuzzing/mod.rs`, `INVENTORY`) is written from.
Input source names who can put bytes there.
Runs: P is the seeded property test in `safix-rs-test`, R is the replay of `fuzz/corpus/<target>/` and `fuzz/regressions/<target>/` in the same check, F is the on-demand libFuzzer target.
V marks a reader that handles a value, to which the canary rule applies.

| Target | Reader | Input source | Oracle | Runs |
| --- | --- | --- | --- | --- |
| `age_header` | `age_header::stanzas` (`binary_stanzas`, `dearmor`) | A raw age file in the tree: anyone who can commit | Round trip from a test encoder of a stanza list (grease dropped on read); armor equivalence, `stanzas(armor(h)) == stanzas(h)`; bytes after the MAC line never change the result; every error is `AgeHeaderUnreadable` | P R F |
| `base64` | `base64::decode`, `encode`, `encode_unpadded` | Age armor and SSH key blobs in the tree | Encode differential against the pinned coreutils `base64 -w0`; round trip `decode(encode(b)) == b` padded and unpadded; canonical acceptance, `decode(t) == Some(b)` implies `t` is `encode(b)` or `encode_unpadded(b)` | P R F (differential in P only) |
| `sha256` | `digest::sha256`, `sha256_hex` | Any bytes: ciphertext, recipient lists, declarations, values | Differential against the pinned coreutils `sha256sum`, one batched invocation over every length 0 to 300 and a seeded random set, which crosses each padding boundary | P only: the function has no branch on content, so a fuzzer adds nothing lengths do not |
| `ssh_tag` | `age_header::ssh_tag`, `ciphertext::is_ssh_recipient`, `is_hybrid_recipient` | Recipient strings in declarations | Composition: `ssh_tag("ssh-ed25519 " + encode(blob)) == encode_unpadded(sha256(blob)[..4])`; a recipient with a control character or a non-alphabet byte is never classed as SSH | P R F |
| `mountinfo` | `install::parse_mount_entry`, `unescape_octal`, `mount_entry_at`, `store_already_mounted` | `/proc/self/mountinfo` on the host being activated: any user who can name a mount point, including FUSE mounts | Round trip from a test encoder that escapes space, tab, newline and backslash as the kernel does (proc(5)): parse yields the fields and `unescape(mount_point)` yields the path bytes; for stacked entries at one path the last wins; `store_already_mounted` is true only for ramfs, or tmpfs with `noswap` on a tmpfs request | P R F |
| `sops_metadata` | `sops::document::recipients_of`, `keys_of`, `holds_key`, `encrypted_update_index`, through `parse_public_document` | A sops document in the tree: anyone who can commit | Format agreement: one generated document rendered as YAML, JSON and, where flat, dotenv and INI gives the same recipients and keys; `holds_key(t, k)` for every `k` in `keys_of(t)`; recipients sorted, deduplicated and non-empty; an index from `encrypted_update_index` decodes back to the key's components; every error is one of the two typed refusals | P R F |
| `stored_value` (V) | `Secret::from_storage_json`, `write_storage_json_to`, `ciphertext::extract_json`, `insert_value`, `check_text_document` | A decrypted document: anyone who can encrypt to the operator | Round trip of any byte value through the storage envelope; insert-then-extract at a generated key path returns the value; a document `check_text_document` accepts renders through a test dotenv or INI encoder to text the `sops_metadata` reader reads back with the same keys; canary | P R F |
| `template` (V) | `install::visit_template`, `render_template`, `validate_template_references` | Template text from a manifest, values from documents | Round trip from a test encoder of literal and reference segments; the precomputed length equals the rendered length; a value containing `<safix:` is never expanded a second time; canary | P R F |
| `runtime_dir` | `install::expand_runtime_dir` | Path templates from a manifest | Differential against an independent left-to-right scanner written in the test; a runtime directory containing `%` or `%r` is substituted literally | P R F |
| `audience_record` | `age_audience::recorded` | A committed record file | Round trip with `line`; canonical acceptance, an accepted text is `line(...)` with or without its newline | P R F |
| `stamp_record` | `stamps::parse` | A committed record file | Round trip with `line`; canonical acceptance (see the decision below on what this finds) | P R F |
| `definition_record` | `definition::recorded` | A committed record file | Round trip with `line`; an accepted text begins with the format tag and one space, and the digest is non-empty with no surrounding whitespace (see Open questions) | P R F |
| `pass_body` (V) | `pass::record_from`, `body_of`, `field_block_at`, `split_bytes_once` | A pass entry: any program or device writing the pass store | Round trip `record_from(body_of(r)) == r` for records `body_of` can write; idempotence `record_from(body_of(record_from(b))) == record_from(b)` for any bytes; canary | P R F |
| `gpg_listing` | `identity::parse_profiles` | `gpg --with-colons` output, whose fields come from imported key material | Round trip from a test encoder of colon-listing records; a fingerprint is accepted only when the validator accepts it; subkey records never attach to a missing primary | P R F |
| `git_ident` | `git::parse_identity` | `git var` output from the operator's configuration | Round trip for names without `<` and addresses without `<` or `>`; the address never contains `>` | P R F |
| `secret_stream` (V) | `Secret::read_line_from`, `read_until_marker` | Standard input of `set`, which may be a pipe from another program | Chunking invariance: a reader that returns one to n bytes per call and injects `Interrupted` gives the same result as a whole slice; differential against splitting the slice on newline; canary | P R F |
| `picker_settings` | `crates/safix/src/picker/settings.rs` `decode` | The picker's settings file in the user's state directory | Round trip with `encode`; total on any text; a `lastChosen` object with non-string members keeps its string members | P R |
| `declaration_file` | `declaration_file::parse`, `resolve`, `Projection::json` (from `toml-declarations`) | A `safix.toml` in the working directory or a parent: anyone who can commit | Total on any text; `resolve` total on any parse result; for every attribute, `json` deserializes into the `model.rs` type the runtime reads, through the existing `deny_unknown_fields` schemas | P R F |
| `composed_template` | `declaration_file::composed::parse` (from `toml-declarations`) | The `composed` field of a declaration | Round trip from a test encoder of `${NAME}` references and `$$` escapes | P R F |
| `dotenv_import` (V) | `import::dotenv::parse` (from `import-and-init`) | A `.env` file the operator names | Round trip from a test encoder (single-quoted, and double-quoted with only `\"` and `\\`); differential against `env -i bash -c 'set -a; . FILE; env -0'` on the accepted subset with no unquoted whitespace, 64 cases batched; canary over every refusal | P R F (differential in P only) |
| `provider_frame` (V) | `provider::frame::FrameDecoder::push`, `set_limit` (from `secretspec-provider`) | Standard input of `safix provider`: the secretspec process | Chunking invariance: any split of one stream yields the same frames and the same first error; no accepted frame exceeds the active limit and a frame of exactly the limit is accepted; round trip from a test encoder; canary | P R F |
| `provider_request` (V) | `provider::request::Request::decode` (from `secretspec-provider`) | A decoded frame | Total; an unknown method maps to `method_not_found` and an unknown member to `invalid_params`; canary over every error | P R F |
| `access_log` | `access::log::records` (from `reason-and-audit-log`) | `access.jsonl` in the user's state directory: anything running as the user | Round trip with the writer's line form; one result per line, in order; an unparsable line is reported by its number and does not hide the records around it | P R F |
| `reason_text` | `access::reason::validate` (from `reason-and-audit-log`) | `--reason` and `SAFIX_REASON`: a coding agent's choice of text | Accepted exactly when trimmed non-empty, at most 512 bytes and free of control characters, checked against an independent predicate in the test | P R F |

Readers considered and left out, each for a stated reason:

- `install::load` and the manifest types, `migrate::read_journal`, `onepassword::parse`, `bitwarden::object_of` and `array_of`, and the user config reader `access::config::parse` from `reason-and-audit-log`: `serde` derives over closed types; the crate is the parser.
- The octal mode check in `install::validate_entries`: `u32::from_str_radix` from the standard library and one mask.
- `crates/safix/src/picker/search.rs` `Field::parse` and `Query::parse`: text the operator types into the picker, not bytes anyone else writes.
- `crates/safix/src/picker/time.rs` `parse_offset`: four digits from the pinned `date`; its input space is small enough that its unit test enumerates the edge cases.
- `bitwarden`'s and `store`'s field walkers: they walk a `serde_json::Value` through `get` and `as_*`, which is total by construction and parses no bytes.

## Decisions

### One oracle function per target, three drivers

Each target is one function `oracle(input: &[u8])` in `crates/safix-core/src/fuzzing/<target>.rs` (and, for `picker_settings`, in the tests of `crates/safix/src/picker/settings.rs`) that runs the reader on the bytes and asserts the oracle with `assert!`.
The property test generates bytes with a `proptest` strategy (structured strategies feed the test encoder, then call the same function), the replay test reads every committed file and calls it, and the libFuzzer target calls it.
A finding from any driver is therefore a finding of the same assertion, and a regression input promoted from libFuzzer is replayed by exactly the code that found it.

The module is compiled under `cfg(any(test, fuzzing))`; `fuzzing` is the configuration flag `cargo fuzz` already passes to every crate it builds, declared in the workspace lints through `unexpected_cfgs`' `check-cfg` list.
The module is `#[doc(hidden)] pub` so the fuzz crate can call it, and it calls the readers from inside the crate, so no reader becomes public; a private reader the module calls is widened to `pub(crate)` and no further.

`picker_settings` has no libFuzzer target: its reader lives in the command's binary crate, which a fuzz crate cannot link, and moving it into the library to fuzz it would move a terminal concern into a crate that has none.
Its property tests and its replay of `fuzz/corpus/picker_settings/` run in that crate's own tests, and `safix-fuzz-lints` excludes that one directory, by name, from the comparison with the `[[bin]]` list.

Alternative: a cargo feature `fuzzing` on `safix-core`.
Rejected because a feature is a published surface of a published crate and is enabled by `cargo deny`'s `all-features`, while a configuration flag exists only in the two builds that set it.

Alternative: oracles in a separate crate.
Rejected because most readers are `pub(crate)` or private, and making them public to test them widens the library's surface for a reason unrelated to its users.

### Every check runs a bounded, seeded property test; fuzzing proper is on demand

Every `nix flake check` runs P and R inside `safix-rs-test`.
Each property uses a configuration built from `ProptestConfig::default()` with three overrides: the case count stated in the inventory (64 by default, 32 where a case spawns a process), the seed fixed to a constant per target unless `PROPTEST_RNG_SEED` is set, and failure persistence switched off.
The fixed seed makes the check a function of the tree; the environment variables (`PROPTEST_CASES`, `PROPTEST_RNG_SEED`) turn the same tests into an on-demand deep run on the stable toolchain with no extra tooling.
Persistence is off because its file would sit where crane does not copy it, as `model.txt` does today; a finding is promoted as a raw input under `fuzz/regressions/<target>/`, which the check does copy.

The budget is that the whole fuzzing module adds at most 20 seconds to `safix-rs-test` on the builder, so the check stays small (at most one minute), and each target's input size is capped at 1 KiB in the property test.
The counts started at 256 and 4 KiB and were lowered after the first measurement, because the sops document reader and the storage envelope were each several seconds per sixteen cases in a debug build on a loaded builder.
The measured before-and-after time is recorded in the task that adds the last target.

F runs only through `nix run .#fuzz -- <target> [seconds]` (default 60 seconds per target, `all` for every target in turn) from the `fuzz` development shell; it writes to `fuzz/artifacts/` and `fuzz/corpus/`, which a person reviews before committing anything.

Alternative: run libFuzzer for a fixed number of iterations inside a check.
Rejected because coverage-guided mutation from a fixed seed corpus is still sensitive to compiler and libFuzzer versions, so the check would not be a function of the tree, and a bounded run long enough to find anything would push the check to medium or large.

Alternative: proptest alone, with no fuzzer.
Rejected because the readers worth fuzzing most (the age header, the sops metadata sniffing, the frame decoder) branch on byte patterns a random generator reaches rarely, and coverage guidance is what reaches them.

### The fuzzer is built by the pinned stable compiler

`cargo-fuzz` 0.13.2 from the pinned nixpkgs drives libFuzzer through `libfuzzer-sys`.
The `fuzz` development shell provides it, a C++ compiler for `libfuzzer-sys`' build script, and the same `rustc` and `cargo` the default shell does.
Targets run with `--sanitizer none`: unsafe code is forbidden in every crate of ours, so the sanitizer's only value would be over dependencies, at roughly twice the cost per execution.

The design first assumed `cargo fuzz` needs unstable flags and set `RUSTC_BOOTSTRAP=1` in the shell and app.
With `--sanitizer none`, the flags it passed (read from cargo's fingerprint of `safix-core`) are all stable codegen options: `-Cpasses=sancov-module`, the `-Cllvm-args=-sanitizer-coverage-*` and `-simplifycfg-branch-fold-threshold=0` options, `--cfg fuzzing`, `-Cdebug-assertions` and `-Ccodegen-units=1`.
A build with `RUSTC_BOOTSTRAP` removed compiled dependencies under those flags without complaint, so the variable was dropped, and the `rust-supply-chain` one-toolchain requirement holds with no exception.
An address or memory sanitizer would need `-Zsanitizer`, so choosing one would reopen this decision.

Alternative: a nightly toolchain from a rust overlay input.
Rejected because it adds a flake input and a second compiler whose behaviour the shipped build never sees, which is exactly what the one-toolchain requirement exists to avoid.

Alternative: `afl.rs` or `honggfuzz-rs`, which build on stable.
Rejected because neither `cargo-afl` nor a `cargo-hfuzz` is packaged in the pinned nixpkgs, and `afl` builds AFL++ from source at build time, which moves a C toolchain build into a crate's build script that `cargo deny` cannot review.

Alternative: `bolero`, one harness for property tests and fuzzers.
Rejected because it duplicates `proptest`, which is already reviewed and in use, and its libFuzzer engine adds nothing `cargo fuzz` lacks.

### The fuzz crate sits outside the workspace, held to the same rules

`fuzz/Cargo.toml` declares its own `[workspace]` and has its own `Cargo.lock`, and the root manifest lists `fuzz` under `workspace.exclude`.
`libfuzzer-sys` therefore never enters the shipped lock file, `buildDepsOnly` never compiles libFuzzer, and `safix-rs-deny` keeps reviewing exactly the shipped graph.

The fuzz crate restates `[workspace.lints]` verbatim, including `unsafe_code = "forbid"`, and inherits it with `lints.workspace = true`; `clippy.toml` is found by walking up from the manifest.
Three checks keep it honest:

- `safix-fuzz-lints` compares the two `[workspace.lints]` tables by `builtins.fromTOML` and fails on any difference, then runs `cargo fmt --check` and `cargo clippy --all-targets -- --deny warnings` over the fuzz crate with `--cfg fuzzing` set, and `cargo clippy -p safix-core --lib` in the root workspace with the same flag, since that is the one configuration of the library `safix-rs-clippy` never compiles.
  It also compares the fuzz crate's `[[bin]]` names with the directory names under `fuzz/corpus/`, less `picker_settings`.
- `safix-fuzz-deny` runs `cargo deny check bans licenses sources` over the fuzz crate's lock file with the root `deny.toml`.
- `safix-fuzz-audit` runs the advisory scan over the same lock file against the pinned `advisory-db`, split from `safix-fuzz-deny` for the reason the shipped pair is split.

`libfuzzer-sys` 0.4.13 is licensed `(MIT OR Apache-2.0) AND NCSA`: the NCSA term covers the vendored libFuzzer sources and was not on the allow list.
The root `deny.toml` gains a `[[licenses.exceptions]]` entry allowing NCSA for `libfuzzer-sys` alone, rather than adding NCSA to the allow list, so no shipped crate can bring it in unremarked.
The fuzz lock adds `libfuzzer-sys` 0.4.13, `arbitrary` 1.5.0, `cc` 1.14.0, `find-msvc-tools` 0.1.18, `jobserver` 0.1.35 and `shlex` 2.0.1 to the crates the shipped graph already has, seeded from the root lock so every shared crate keeps the shipped version.

Whether `fuzz_target!`'s expansion (an exported unmangled function) trips `forbid(unsafe_code)` is verified by the task that adds the first target.
If it does, this decision cannot hold as written and the change returns to the owner rather than relaxing the lint.

Alternative: the fuzz crate as a workspace member with `libfuzzer-sys` optional.
Rejected because an optional dependency is still resolved into the shipped lock file and reviewed as part of the shipped graph, which is the confusion the split avoids.

### The corpus is part of the check's source, and an empty corpus is red

`modules/flake/rust.nix` extends the source filter to keep every file under `fuzz/corpus/` and `fuzz/regressions/`.
The replay test asserts, for every inventory row with R, that `fuzz/corpus/<target>/` holds at least one file, and that every directory under `fuzz/corpus/` and `fuzz/regressions/` names a row.
A filter that drops the directories, a row without seeds, and a directory without a row are all red in `safix-rs-test`; together with the `[[bin]]` comparison in `safix-fuzz-lints`, inventory, corpus and targets cannot drift apart.

Seeds are hand-written, one or two per target, each the smallest input that reaches the reader's main branch (for example, a two-stanza binary age header and its armored form).
Corpus files growing out of a fuzzing run are committed only after `cargo fuzz cmin`, so the replay stays small.

The same filter change copies `crates/safix-core/proptest-regressions/`, so the existing `model.txt` case is replayed by the check for the first time.

### Differential references are pinned coreutils, not new crates

The SHA-256 and base64 references are the coreutils `sha256sum` and `base64` that `safix-rs-test` already has through the standard environment; the check adds `pkgs.coreutils` to `nativeBuildInputs` explicitly so the reference is named rather than incidental.
A test that cannot find the tool fails; it does not skip.

`sha256sum` runs once per property over a temporary directory of every generated input.
For base64, only the encoder is compared with the tool: coreutils' decoder is more lenient than ours (it ignores newlines), so its acceptance set is not a reference.
The decoder is pinned instead by round trip (every encoding is accepted) and canonical acceptance (only encodings are accepted), which together with the compared encoder fix its acceptance set exactly.

The dotenv differential uses `bash` from the same environment, 64 cases each written to a file and sourced in one `bash` process per case.

Alternative: the `sha2` and `base64` crates as dev-dependencies.
Rejected because `rust-supply-chain` makes every addition a decision, the comment in `digest.rs` records that SHA-256 was written out to avoid this graph growth, and a tool already in the closure answers the same question.

### Canonical acceptance, and what it finds

Three record readers are documented as strict: "every deviation is nothing".
The oracle for them is that an accepted text is one the writer could have produced.
Run by hand against the source while drafting this table:

- `age_audience::recorded` holds it.
- `stamps::parse` does not: `str::parse::<u64>` accepts a leading `+` and leading zeros, and `trim_end_matches('\n')` accepts any number of trailing newlines, so `safix-stamps-v1 created=+05 updated=7\n\n` reads as stamps the writer never writes.
  The reader is tightened to its documented contract: digits only, no leading zero except `0` itself, at most one trailing newline.
  No record `safix` wrote is affected, and a record that now fails to parse is refused naming its path, which is the existing behaviour for a malformed record.
- `definition::recorded` does not either, and its documentation does not claim strictness: it trims the digest and accepts any non-empty text, including one containing a newline.
  A wrong digest is reported as drift, which is conservative, so this design does not change it; the oracle asserts what the reader documents, and the question is listed below.

### The canary rule

Every target marked V wraps each generated value with a fixed canary, `SAFIX_FUZZ_CANARY_DO_NOT_LOG`, and asserts that no refusal's `Display` or `Debug` rendering contains it.
An input that already contains the canary is returned from without running the reader, so a canary seen in output can only have come from a value path; libFuzzer's comparison tracing can learn the canary from the oracle's own check, and this keeps such inputs from producing false findings.

The committed inputs and the fuzzing log may never contain the canary either: a test in `safix-rs-test` scans every committed file under `fuzz/corpus/` and `fuzz/regressions/`, and `nix run .#fuzz` scans the log it writes before it exits and fails on a match.
The constant is spelled once, in `fuzzing/mod.rs`, by `concat!` of two halves, so a plain search of the tree for the whole string finds only places it leaked to.

## Depends on

Each assumption was confirmed by the owning change's author on 2026-12-11 except where marked.

- `toml-declarations`: `crates/safix-core/src/declaration_file/`, `parse(text: &str) -> Result<DeclarationFile>` with no I/O, `Declarations::from_file(DeclarationFile) -> Result<Declarations>` with no I/O, `resolve(&Declarations) -> Result<Projection>`, `Projection::json(Attribute) -> serde_json::Value`, and `composed::parse(&str) -> Result<Vec<Segment>, Malformed>`; TOML syntax through `toml_edit` 0.25.
  `load(path, repository_root)` follows `extends` and does I/O, so the target calls `parse`, `Declarations::from_file` and `resolve` only (seam restated by that change's author after it landed).
  The resolver-agreement check between the Nix and Rust resolvers is that change's; this change does not duplicate it.
- `import-and-init`: `crates/safix-core/src/import/dotenv.rs`, `parse(bytes: &[u8]) -> Result<Vec<import::Assignment>>` with `import::Assignment { key: String, line: Option<usize>, value: Secret }`, where `line` is always set for dotenv and `None` only for JSON sources; hand-written; refusals carry line and key and never value bytes; no production encoder, so the round-trip encoder is test-only (signature restated by that change's author after it was built).
- `secretspec-provider`: `crates/safix-core/src/provider/frame.rs`, `FrameDecoder::new(limit)`, `push(&[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, ProtocolError>`, `set_limit` refused mid-frame, absolute limit 1 048 576 bytes and negotiated limits 4096 to 1 048 576; `provider/request.rs`, `Request::decode(&[u8]) -> Result<Request, ProtocolError>` over `serde_json`.
- `reason-and-audit-log`: `access::log::records(text: &str) -> Vec<Result<Record, LineUnreadable>>` with `LineUnreadable { line: usize, problem: String }`, one `serde_json` parse per line with an unparsable line reported by number and not fatal; `access::reason::validate(text: &str) -> Result<()>` (signatures restated by that change's author after it was built).
  Its user config reader, `access::config::parse`, is `toml_edit::de` into a closed type with unknown fields denied, so it joins the excluded list for the reason the manifest does.
- Every sibling target lands with the sibling's code: the row, seeds and oracle are tasks here, ordered after the reader exists.

## Risks / Trade-offs

- [A property test with a fixed seed explores the same cases forever] → The seed is a deliberate trade for a check that is a function of the tree; breadth comes from the on-demand fuzzer and from `PROPTEST_RNG_SEED`, and anything either finds is committed.
- [`cargo-fuzz` starts passing an unstable flag in a later version] → The fuzzer's build fails on the pinned stable compiler, visibly, and the choice between a bounded `RUSTC_BOOTSTRAP` and the alternatives above returns to the owner.
- [YAML aliases make a small sops document expand to a large value] → `serde_norway` bounds alias expansion; the `sops_metadata` target's input cap and libFuzzer's per-input timeout turn a slow input into a finding.
- [A test encoder shares a mistake with the reader it checks] → Each encoder is written from the format's own documentation (proc(5), the age v1 specification, the pass convention in `pass.rs`), and each drill below seeds a bug in the reader, not in the encoder, and must turn the target red.
- [Oracles over sibling readers are written before the readers settle] → Those rows are the last task group and can be adjusted by the sibling's author; their absence never blocks the existing targets.

## Migration Plan

None for users.
The narrower stamp reader affects only hand-edited records, which are refused with the existing malformed-record refusal naming the path.

## Open Questions

- Should `definition::recorded` be tightened to the shape `age_audience::recorded` checks (sixty-four lowercase hexadecimal digits, one optional newline)?
  Today a malformed digest reads as drift, which is safe; tightening would make it read as "no record", which changes what `check` reports.
  Either answer changes one assertion in the `definition_record` oracle and nothing else in this change.
