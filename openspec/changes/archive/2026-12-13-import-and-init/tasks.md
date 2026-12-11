# Tasks

New files under `crates/` and `modules/` must be tracked before `nix build .#checks...` can see them; send their paths to the orchestrator and verify with `cargo` meanwhile.
Long commands run as `set -o pipefail; <cmd> 2>&1 | tee logs/import-and-init-$(date +%Y%m%d-%H%M%S).log`.

## 1. Source readers

- [x] 1.1 Create `crates/safix-core/src/import/dotenv.rs` with `pub fn parse(bytes: &[u8]) -> Result<Vec<Assignment>>` and `Assignment { key, line, value: Secret }`, implementing the grammar and the refusals in design.md ("A hand-written dotenv reader"), each refusal an `Error::ImportSourceUnparsable { line, key, reason }` carrying no value byte; add the variant and its code `safix::import_source_unparsable` to `crates/safix-core/src/error/`.
  Verify `cargo test -p safix-core --lib import::dotenv`.
- [x] 1.2 Add the corpus under `crates/safix-core/tests/corpus/dotenv/`: one case per accepted construct (comment, blank, `export`, unquoted with trailing comment, single-quoted multi-line, double-quoted with `\"` and `\\`, CRLF line ends) and per refusal reason (`$` unquoted and double-quoted, backtick, `\n` in double quotes, repeated key, unterminated quote, trailing text, non-UTF-8, malformed key), each with an `.expected` file of keys and hex values or the reason and line; add `crates/safix-core/tests/dotenv_corpus.rs` that runs every case.
  Verify `cargo test -p safix-core --test dotenv_corpus`.
- [x] 1.3 Add the differential test to `dotenv_corpus.rs`: for each accepted case with no unquoted blank inside a value, run `env -i bash --noprofile --norc -c 'set -a; . ./case.env; env -0'` and compare the added variables with `parse` byte for byte; register it in `modules/flake/checks/import.nix` as `checks.safix-import-dotenv-differential` with a comment naming its claim and drill; the check names the corpus to the compiled test through `SAFIX_DOTENV_CORPUS` and carries `bash`.
  Verify `nix build .#checks.x86_64-linux.safix-import-dotenv-differential`.
  Ran `SAFIX_DOTENV_CORPUS=$PWD/crates/safix-core/tests/corpus/dotenv cargo test --locked -p safix-core --test dotenv_corpus`: 2 passed; with the variable naming a missing directory both tests fail on "the corpus directory exists". `nix eval .#checks.x86_64-linux.safix-import-dotenv-differential.drvPath` evaluates, with the corpus in the store and `bash` among the inputs; the `nix build` is not run here. Drill: keeping the backslash of a `\"` or `\\` escape in double quotes turned `bash_reads_every_accepted_case_the_same_way` red on `double-escapes.env`; reverted.
- [x] 1.4 Add proptest properties in `dotenv.rs`: round trip through a test-only encoder (single-quoted, and double-quoted with only the two escapes) returns the generated assignments; no refusal's `Display` or `Debug` contains a generated canary value.
  Verify `cargo test -p safix-core --lib import::dotenv::properties`.
- [x] 1.5 Severity drill: make the reader treat `\n` inside double quotes as a newline; the corpus case for that refusal and the differential test must go red.
  Then make the reader expand `$HOME` from the environment; the `$` corpus cases must go red.
  Then include the value in the unterminated-quote refusal's message; the canary property must go red.
  Revert all three.
- [x] 1.6 Create `crates/safix-core/src/import/json.rs` reading one object of string values with `serde_json`, copying each into a `Secret` and wiping the parsed tree with `ciphertext::wipe_json`; a non-object top level or a non-string value refuses with `ImportSourceUnparsable` naming the key and type.
  Verify `cargo test -p safix-core --lib import::json`.
- [x] 1.7 Add the source opener in `crates/safix-core/src/import.rs`: path or `-`, `--format` override, `.json` suffix detection, `O_NOFOLLOW` open through `rustix`, regular-file check, 1 MiB bound, device, inode and SHA-256 recorded; `Error::ImportSourceNotRegular` and its code.
  Verify `cargo test -p safix-core --lib import::source`, including a symbolic link, a directory and an oversized file.

## 2. The import plan and the verb

- [x] 2.1 In `crates/safix-core/src/import.rs`, build the plan: match each key to the entry whose `contract.profiles.<p>.<entry>.variable` equals it, refuse with `ImportUndeclared`, `ImportEntryDerived`, `ImportKeyUnmappable` (through `deliver::refused_variable`) and the existing `UnknownName` for an entry the person does not hold, judge every target with `set::refuse_bad_repository_state`, and classify each key as import, held-equal, held-different or empty, decrypting held values with `Identities::from_environment()`.
  Verify `cargo test -p safix-core --lib import::plan`.
- [x] 2.2 Add `import` to `VERBS` in `crates/safix/src/main.rs` between `set` and `edit`, with `usage::IMPORT` help covering the sources, `--only`, `--format`, `--declare`, `--delete-source`, `--yes`, that no value is ever printed, and the plan line format; add the verb to `usage::SCAFFOLD`.
  Verify `cargo test -p safix --bin safix` (the test asserting every verb appears in `SCAFFOLD`) and `cargo run -p safix --bin safix -- import -h`.
- [x] 2.3 Add `crates/safix/tests/import.rs` with `an_undeclared_key_stops_the_run_unwritten`: a fixture repository with `API_KEY` declared and a `.env` holding `API_KEY` and `STRIPE_KEY`; the run exits non-zero with `safix::import_undeclared` naming `STRIPE_KEY` and its line, and `git rev-list --count HEAD` and every file are unchanged.
  Register it as `checks.safix-import-undeclared`.
  Verify `nix build .#checks.x86_64-linux.safix-import-undeclared`.
- [x] 2.4 Severity drill: move the undeclared-key refusal after the first write; `safix-import-undeclared` must go red on the commit count.
  Revert.

## 3. Writing through set

- [x] 3.1 Implement the write phase: one `set::run_committing` per key to import with a `ValueSource` handing over the parsed `Secret`, subject `chore(safix): import <entry> for <user> from <file name>`; empty values reported and skipped; the closing line counts imported, held-equal, held-different and empty.
  Verify `cargo test -p safix-core --lib import::write`.
- [x] 3.2 In `crates/safix/tests/import.rs`, add `a_dotenv_import_lands_each_value_under_its_entry`: three keys including a single-quoted multi-line value; each entry decrypts with the real `sops` to the source bytes, three commits exist, and no commit message, output line or file in the repository contains any value (canary).
  Register `checks.safix-import-values`.
  Verify `nix build .#checks.x86_64-linux.safix-import-values`.
- [x] 3.3 Add `a_held_value_is_never_replaced` (an entry holding different bytes is byte-identical afterwards and reported as differing) and `an_interrupted_import_resumes` (a git shim failing the third commit, then a rerun importing the rest with no entry written twice); register `checks.safix-import-held` and `checks.safix-import-resume`.
  Verify `nix build .#checks.x86_64-linux.safix-import-held .#checks.x86_64-linux.safix-import-resume`.
- [x] 3.4 Extend `crates/safix/tests/syscall_proof.rs` with an import run from a dotenv file and from `-`: every write of a source value goes to a pipe.
  Verify `nix build .#checks.x86_64-linux.safix-syscall-proof`.
  Added `every_plaintext_write_of_an_imported_value_goes_to_a_pipe` (one `safix.toml` repository per source, the stored value read back and at least one write observed). Ran `cargo test --locked -p safix --test syscall_proof`: it passed; the two generator readings failed with "bwrap is not available" on this host. The `nix build` is not run here.
- [x] 3.5 Severity drill: classify held-different entries as import; `safix-import-held` must go red.
  Then print the value in the plan line; `safix-import-values` must go red on the canary.
  Revert both.

## 4. Deleting the source

- [x] 4.1 Implement the gate in design.md order: accounting (`ImportDeleteUnaccounted`), verification from the committed file with recipient comparison (`ImportVerificationFailed`), source identity and digest (`ImportSourceChanged`), confirmation (`ImportDeleteUnconfirmed`), unlink and parent `fsync`; refuse `--delete-source` with `-` (`ImportDeleteFromStream`); add the variants and codes.
  Verify `cargo test -p safix-core --lib import::delete`.
- [x] 4.2 Implement the git disclosure: `ls-files --error-unmatch`, `check-ignore`, `rev-list --all --count -- <path>` through the existing git driver, printed for every source inside a working tree, with the per-entry rotation remedy for a committed source.
  Verify `cargo test -p safix-core --lib import::disclosure`.
- [x] 4.3 In `crates/safix/tests/import.rs`, add `the_source_is_deleted_only_when_every_key_is_verified` (with `--yes`: deleted, and the output states it was unlinked and not overwritten), `one_unaccounted_key_keeps_the_source` (`--only`), `a_changed_source_is_kept` (the test's git shim appends to the source between the last commit and the gate), `no_confirmation_keeps_the_source` (no terminal, no `--yes`), and `a_committed_source_is_disclosed` (source committed earlier; output names history and the rotation remedy per entry); register each as `checks.safix-import-delete-*`.
  Verify `nix build .#checks.x86_64-linux.safix-import-delete-verified .#checks.x86_64-linux.safix-import-delete-unaccounted .#checks.x86_64-linux.safix-import-delete-changed .#checks.x86_64-linux.safix-import-delete-unconfirmed .#checks.x86_64-linux.safix-import-delete-disclosed`.
- [x] 4.4 Add `a_verification_mismatch_keeps_the_source`: a test-only hook in the git shim rewrites one committed entry to another value after its commit; the run refuses with `safix::import_verification_failed` and the source exists.
  Register `checks.safix-import-delete-mismatch`.
  Verify `nix build .#checks.x86_64-linux.safix-import-delete-mismatch`.
- [x] 4.5 Severity drill: verify against the in-memory candidate instead of the committed file; `safix-import-delete-mismatch` must go red.
  Then skip the digest comparison; `safix-import-delete-changed` must go red.
  Then count held-different keys as accounted; `safix-import-held` stays green and the deletion case in `safix-import-delete-unaccounted` covering a differing value must go red.
  Revert all three.
  `one_unaccounted_key_keeps_the_source` gained the held-value case the third drill names (an entry holding other bytes, `--delete-source --yes`: refused `import_delete_unaccounted`, source kept, held value unchanged). Observed with `cargo test --locked -p safix --test import`: the first drill turned `a_verification_mismatch_keeps_the_source` red (no refusal; the source was deleted), the second turned `a_changed_source_is_kept` red (no refusal), the third turned `one_unaccounted_key_keeps_the_source` red (no refusal, "1 held with a different value") while `a_held_value_is_never_replaced` passed. All reverted.

## 5. Declaring into safix.toml

- [x] 5.1 Enable `toml_edit`'s `display` feature in `Cargo.toml`, recording the `toml_writer` addition (licence, repository, size, no dependencies, `forbid(unsafe_code)`) in the comment beside the dependency.
  Verify `nix build .#checks.x86_64-linux.safix-rs-deny .#checks.x86_64-linux.safix-rs-audit`.
- [x] 5.2 Add `declaration_file::insert_declaration(document, profile, key, holder)` in the `toml-declarations` module, apart from `parse` and `load`, inserting into the profile table wherever and however it is written (standard table, inline, dotted), refusing an existing key, and passing the edited text through `load` before it is written.
  Verify `cargo test -p safix-core --lib declaration_file::insert`, with fixtures carrying comments, blank lines and out-of-order keys, asserting the output differs from the input only by the inserted line.
- [x] 5.3 Implement `--declare` in `import`: refuse unless the source is a declaration file (`ImportDeclareNeedsFile`), insert, stage, regenerate `.sops.yaml`, commit both before the first value write; for Nix declarations, the undeclared refusal prints the `safix.toml` lines and the Nix attribute.
  Verify `cargo test -p safix-core --lib import::declare`.
- [x] 5.4 Add `declare_preserves_the_file_and_precedes_the_values` to `crates/safix/tests/import.rs`: diff of `safix.toml` is the inserted lines only, the declaration commit is the parent of the first value commit, and the entry decrypts; register `checks.safix-import-declare`.
  Verify `nix build .#checks.x86_64-linux.safix-import-declare`.
- [x] 5.5 Severity drill: reserialize the whole document instead of editing in place; `safix-import-declare` must go red on the diff.
  Revert.
  Observed with `cargo test --locked -p safix --test import declare_preserves_the_file_and_precedes_the_values`: `DocumentMut::fmt` alone left the test green; clearing every table's decor and then formatting (which drops the fixture's leading comment) turned it red on "the file before the run is a prefix of the file after it". Reverted.

## 6. init

- [x] 6.1 Create `crates/safix-core/src/init.rs` implementing the eight steps in design.md, reusing the identity module's generator (minting only after confirmation) and the `keygen --show` path for the recipient, `adduser`'s recipient-shape check, the dotenv reader for names, the Rust resolver for `policyText`, and `git::commit_two_roots` for the commit; add `InitDeclarationsExist` and its code.
  Verify `cargo test -p safix-core --lib init`.
- [x] 6.2 Add `init` to `VERBS` before `set`, with `usage::INIT` help naming the three-command path, that values are never read into the file, and the Nix lines it prints; add it to `usage::SCAFFOLD`.
  Verify `cargo test -p safix --bin safix` and `cargo run -p safix --bin safix -- init -h`.
- [x] 6.3 Add `crates/safix/tests/init.rs` with `init_writes_names_and_never_values` (canary values in `.env`; absent from `safix.toml`, output and commit; keys in source order), `init_mints_an_identity_only_when_none_exists` (an empty identity file gains one identity; an existing one is byte-identical and its recipient is used), `a_second_init_is_refused`, `init_beside_a_flake_edits_no_nix` (every `.nix` byte-identical; output shows both forms), and `an_unmappable_key_is_refused_at_init` (`LD_PRELOAD`, `_X`); register each as `checks.safix-init-*`.
  Verify `nix build .#checks.x86_64-linux.safix-init-names .#checks.x86_64-linux.safix-init-identity .#checks.x86_64-linux.safix-init-exists .#checks.x86_64-linux.safix-init-flake .#checks.x86_64-linux.safix-init-unmappable`.
- [x] 6.4 Severity drill: write each value as the declaration's `default`; `safix-init-names` must go red on the canary.
  Then truncate the identity file before appending; `safix-init-identity` must go red.
  Revert both.
  `init_mints_an_identity_only_when_none_exists` gained a third case, because neither existing case reaches the append with anything to lose: an identity file holding only a comment gains exactly one identity and keeps the comment ahead of it. Observed with `cargo test --locked -p safix --test init`: the `default` drill turned `init_writes_names_and_never_values` red on "a value escaped"; emptying the earlier contents before the append turned `init_mints_an_identity_only_when_none_exists` red on "minting replaced what the identity file held"; treating the earlier contents as absent instead made the no-clobber publication refuse the mint ("No-clobber identity publication failed"), which also failed it. All reverted.

## 7. set --missing

- [x] 7.1 Implement `set --missing [<user>]` in `crates/safix-core/src/set.rs` and `crates/safix/src/main.rs`: select required, valueless, non-generated entries with `check`'s structure-only test, print the file and key, prompt, skip on an empty first answer, commit per value; refuse without a terminal (`MissingNeedsTerminal`); update `usage::SET`.
  Verify `cargo test -p safix-core --lib set::missing`.
- [x] 7.2 Add `safix set --missing` to the remedy of `check`'s valueless-entry finding in `crates/safix-core/src/check.rs`.
  Verify `cargo test -p safix-core --lib check`.
- [x] 7.3 Add `set_missing_prompts_for_each_empty_required_entry` to `crates/safix/tests/write_path.rs` through the existing pty harness: four entries, two prompts, two commits, a skip named at the end; and `set_missing_without_a_terminal_is_refused`; register `checks.safix-set-missing`.
  Verify `nix build .#checks.x86_64-linux.safix-set-missing`.
- [x] 7.4 Severity drill: drop the generator filter; `safix-set-missing` must go red on the prompt count.
  Revert.
  The fixture now declares `FOXTROT = { type = "password", generate = { length = 24 } }`, so a typed generator is what the filter spares, and the feed ends with end of input so a prompt beyond the expected ones refuses at once instead of waiting on the terminal. Observed with `cargo test --locked -p safix --test set_missing`: dropping the generator filter prompted for `foxtrot`, which read the end of input ("no value read"), and the test failed on the run's exit within 9 s; dropping the required filter prompted for `echo` the same way and failed within 9 s. Both reverted.

## 8. Documentation and the reserved verb

- [x] 8.1 Replace the `import` line of the reserved-verb paragraph in `crates/safix/src/usage.rs` (`SCAFFOLD`, lines 1420-1423) and `docs/reference/cli.md:660-662` with the statement that `import` is built and `export` stays retired; add `## init` and `## import` sections and the `--missing` form under `## set` to `docs/reference/cli.md`, and both verbs to its table.
  Verify `grep -n "no scaffold and no partial parser" crates/ docs/ -r` finds nothing, and `nix build .#checks.x86_64-linux.treefmt`.
- [x] 8.2 Add the "Importing and initialising" section to `docs/reference/refusals.md` with every code from design.md.
  Verify `cargo test -p safix-core --lib error` (the test tying `Code::ALL` to the reference page, if present) or a `grep` of each code in the page.
- [x] 8.3 Write `docs/guides/onboarding-an-existing-project.md`: the three commands, what each prints, the deletion gate, the history disclosure and rotation, refused dotenv lines and their single-quoted rewrite, and pointing a flake at `safix.toml`.
  Verify every command in it against the `safix-onboarding-path` check below.

## 9. Integration

- [x] 9.1 Add `crates/safix/tests/onboarding.rs` with `three_commands_from_a_dotenv_to_a_running_process`: a git repository holding only `.env`, an empty identity directory, `init --from .env --yes`, `import .env --delete-source --yes`, `run -- env`; every variable reaches the child under its original name, `.env` is gone, and no value appears in the repository or the output; register `checks.safix-onboarding-path`.
  Verify `nix build .#checks.x86_64-linux.safix-onboarding-path`.
- [x] 9.2 Severity drill: map keys to entries by `lowercase(key)` instead of the contract's `variable`, with a `NodeEnv` key in the fixture; `safix-onboarding-path` must go red on the variable name the child sees.
  Revert.
  `NodeEnv` alone cannot tell the two mappings apart, because `init` names its entry `nodeenv`. The test now renames the scaffolded `API_KEY = {}` to `api = { variable = "API_KEY" }` and commits it before the import. Observed with `cargo test --locked -p safix --test onboarding`: the lowercase mapping turned it red at the import, which refused with the unknown-name refusal for `api`, before any child ran. Reverted.
- [x] 9.3 Run the core checks: `nix build .#checks.x86_64-linux.safix-rs-test .#checks.x86_64-linux.safix-rs-clippy .#checks.x86_64-linux.safix-rs-fmt .#checks.x86_64-linux.safix-rs-deny .#checks.x86_64-linux.safix-cli .#checks.x86_64-linux.safix-refusals`.
  All six passed in `nix flake check --keep-going` on x86_64-linux over the committed tree (`logs/flake-check-integrated-20261213-010009.log`), together with every `safix-import-*`, `safix-init-*`, `safix-set-missing`, `safix-onboarding-path` and `safix-syscall-proof` check the groups above name (the init checks are `safix-init-names`, `safix-init-identity`, `safix-init-second`, `safix-init-flake` and `safix-init-unmappable`).

## Workflow follow-up

- The orchestrator writes the CHANGELOG entry after implementation.
- Implementation waits for `toml-declarations` (the seam and `declaration_file`) and `process-delivery` (`run`, `deliver::refused_variable`); groups 1 and 4.2 do not.
- Merge this change's `safix-cli` delta with `process-delivery`'s for the reserved-verbs requirement before archiving either.
- Archive the change once the checks above are green.
