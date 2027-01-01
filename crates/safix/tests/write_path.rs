//! What `set` does to a repository, and what it refuses to do to one.
//!
//! These are the claims a hand-run `sops` would have made the operator
//! responsible for: that a value lands in the file the declarations place it in
//! and under the key it is read by, that a file created for it acquires its
//! recipients from the creation rules rather than from anywhere else, that
//! setting one key disturbs no other, that a run which changes nothing commits
//! nothing, and that a run which aborts leaves neither a partial file nor a
//! plaintext value behind.
//!
//! Every expectation here is a literal written in the test. Nothing is obtained
//! by running a second implementation, and nothing is re-derived by calling the
//! path that produced it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
// `too_many_lines` is allowed because one test per retired mode is the unit the
// parity table names: splitting a mode in half to satisfy a line count would
// leave a row of that table naming two tests and neither of them the mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::collections::BTreeSet;
use std::time::Duration;

use harness::{ALICE_FILE, Addressee, Fixture, SHARED_FILE};
use serde_json::json;

/// A file the declarations place a secret in, that nobody has run sops on yet,
/// is created through sops so the creation rules choose its recipients.
#[test]
fn set_new_creates_the_file_through_the_creation_rules() {
    let fixture = Fixture::new();

    fixture
        .set("alice", "wifi-psk", "CANARY-shared-value")
        .expect_success("set on a new file");

    assert!(fixture.exists(SHARED_FILE), "the audience file was created");

    // Created THROUGH sops: both halves of the audience are recipients. A file
    // encrypted to the writer alone would satisfy "it is encrypted" and hand the
    // other party a file they cannot open.
    let document = fixture.read(SHARED_FILE);
    assert!(document.contains(&fixture.alice), "encrypted to alice");
    assert!(document.contains(&fixture.bob), "encrypted to bob");
    assert!(document.contains("ENC[AES256_GCM"), "holds sops ciphertext");

    assert_eq!(
        fixture.value(SHARED_FILE, "wifi-psk"),
        "CANARY-shared-value",
        "the value round-trips under the resolved key"
    );

    assert_eq!(
        fixture.subject("HEAD"),
        "chore(safix): set wifi-psk for alice",
        "the commit names the secret"
    );
    assert_eq!(
        fixture.paths_in("HEAD"),
        vec![
            SHARED_FILE.to_owned(),
            "state/safix/definitions/bob/wifi-psk.stamps".to_owned(),
        ],
        "the commit is the one file and the stamp dating it"
    );
    assert!(
        !fixture.message("HEAD").contains("CANARY-shared-value"),
        "the commit message carries the value"
    );
    assert_eq!(fixture.status(), "", "the tree is clean after the write");

    // One rule per audience, from the other side: a file created for alice
    // alone must not name bob. A single rule covering both would hand a grant's
    // recipient everything its owner holds and pass every assertion above.
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    assert!(
        !fixture.read(ALICE_FILE).contains(&fixture.bob),
        "alice's own file names bob as a recipient"
    );
}

/// One key takes the new value, the rest of the file keeps its values under a new
/// data key; the same value twice leaves the file untouched and commits nothing.
#[test]
fn set_existing_moves_one_key_and_keeps_the_others_under_a_new_data_key() {
    let fixture = Fixture::new();
    fixture.make_sops_file(
        ALICE_FILE,
        &[
            "api-token",
            "mail-password",
            "bystander-one",
            "bystander-two",
        ],
    );

    let bystanders = ["mail-password", "bystander-one", "bystander-two"];
    let before = fixture.ciphertext_lines(ALICE_FILE);
    let head_before = fixture.head();

    fixture
        .set("alice", "api-token", "CANARY-api-v1")
        .expect_success("set on an existing file");

    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "CANARY-api-v1");
    let after = fixture.ciphertext_lines(ALICE_FILE);
    for key in bystanders {
        assert_eq!(
            fixture.value(ALICE_FILE, key),
            format!("fixture-value-for-{key}"),
            "bystander key '{key}' lost its value to the write"
        );
        assert_ne!(
            after.get(key),
            before.get(key),
            "bystander key '{key}' is still under the data key the file had before the write"
        );
    }
    assert_ne!(fixture.head(), head_before, "the write produced no commit");

    // Idempotent, and severe only because the second boundary is waited out:
    // sops stamps `lastmodified` at one-second resolution and reuses an
    // unchanged value's IV, so a re-run inside the same second is byte-identical
    // whether or not `--idempotent` was passed. Without the wait the assertion
    // would hold over a command that had dropped the flag.
    let snapshot = fixture.read(ALICE_FILE);
    let head_after = fixture.head();
    std::thread::sleep(Duration::from_millis(1_100));
    let rerun = fixture
        .set("alice", "api-token", "CANARY-api-v1")
        .expect_success("the idempotent re-run");
    assert_eq!(
        fixture.read(ALICE_FILE),
        snapshot,
        "re-setting the same value rewrote the file"
    );
    assert_eq!(fixture.head(), head_after, "the re-run made a commit");
    rerun.says("unchanged");

    // A different value moves the target key and keeps every other value.
    fixture
        .set("alice", "api-token", "CANARY-api-v2")
        .expect_success("the rotation");
    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "CANARY-api-v2");
    for key in bystanders {
        assert_eq!(
            fixture.value(ALICE_FILE, key),
            format!("fixture-value-for-{key}"),
            "bystander key '{key}' lost its value to the rotation"
        );
    }

    // An entry may name a key that differs from the secret's name, and the value
    // follows the key. Writing under the name would leave a profile reading an
    // absent key while this reported success.
    fixture
        .set("alice", "aliased-secret", "CANARY-aliased")
        .expect_success("the aliased set");
    assert_eq!(fixture.value(ALICE_FILE, "custom-key"), "CANARY-aliased");
    assert!(
        !fixture
            .ciphertext_lines(ALICE_FILE)
            .contains_key("aliased-secret"),
        "an entry with a sopsKey also wrote a key named after the secret"
    );

    // A mistyped confirmation writes nothing at all. Typed at a terminal, which
    // is the only place a confirmation is asked for: a piped value has no typist
    // and is read once.
    let snapshot = fixture.read(ALICE_FILE);
    fixture
        .set_on_a_terminal(
            &["set", "alice", "api-token"],
            "CANARY-typo-a\nCANARY-typo-b\n",
        )
        .expect_refusal("a mismatched confirmation");
    assert_eq!(
        fixture.read(ALICE_FILE),
        snapshot,
        "a mismatched confirmation still wrote the file"
    );
}

/// Every refusal, each for its own reason, none of them writing anything.
///
/// The claim is not that the run fails: it is that each condition produces its
/// own code and its own prose, so an operator's next move differs by why the
/// value could not be stored.
#[test]
fn refusals_each_have_their_own_code_and_leave_the_tree_alone() {
    let fixture = Fixture::new();
    let mut codes = Vec::new();

    // A name no declaration covers, named against all three declaration
    // surfaces — and against no option path outside safix's namespace.
    let refused = fixture
        .set("alice", "not-declared-anywhere", "CANARY-unknown")
        .expect_refusal("an undeclared name");
    refused.says("flake.safix.catalogue.not-declared-anywhere");
    refused.says("flake.safix.users.alice.private.not-declared-anywhere");
    refused.says("sharedWith.alice.not-declared-anywhere");
    refused.silent_about("flake.users.");
    refused.silent_about("flake.homeSecrets.");
    assert_eq!(fixture.status(), "", "the refused name touched the tree");
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "not-declared-anywhere"], "CANARY-unknown")
            .refusal_code(),
    );

    // A declared name whose file the policy writes no rule for. The refusal
    // names the regenerator rather than writing an unruled file: sops emits
    // nothing and exits non-zero when no creation rule matches, so a command
    // redirecting straight to the final path would leave an empty unruled file
    // beside the others.
    let refused = fixture
        .set("alice", "no-rule-secret", "CANARY-norule")
        .expect_refusal("a path with no creation rule");
    refused.says("no creation rule");
    refused.says("safix fix");
    assert!(
        !fixture.exists("secrets/safix/users/carol/secrets.yaml"),
        "an unruled file was created"
    );
    assert_eq!(fixture.status(), "", "the no-rule refusal left something");
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "no-rule-secret"], "CANARY-norule")
            .refusal_code(),
    );

    // A placement outside `*.yaml`. Every generated rule ends in `\.yaml$` so a
    // sweep can never reach encrypted material safix did not place.
    let refused = fixture
        .set("alice", "not-yaml", "CANARY-notyaml")
        .expect_refusal("a non-yaml placement");
    refused.says("not a *.yaml path");
    assert!(
        !fixture.exists("secrets/safix/users/alice/secret.age"),
        "a non-yaml file was written"
    );
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "not-yaml"], "x")
            .refusal_code(),
    );

    // An empty value is the written-but-empty state a truncated write leaves,
    // and a probe matching the key name alone would call it converged. Refused
    // from both sources: an empty pipe is what a failed upstream command leaves,
    // and an empty first line is what a person who pressed return twice typed.
    fixture
        .run_with(&["set", "alice", "api-token"], "")
        .expect_refusal("an empty pipe");
    fixture
        .set_on_a_terminal(&["set", "alice", "api-token"], "\n\n")
        .expect_refusal("an empty typed value");
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "api-token"], "")
            .refusal_code(),
    );

    // An unknown user is a distinct refusal from an unknown name.
    let refused = fixture
        .set("carol", "api-token", "CANARY-nouser")
        .expect_refusal("an undeclared user");
    refused.says("not a declared user");
    codes.push(
        fixture
            .run_graphical_with(&["set", "carol", "api-token"], "x")
            .refusal_code(),
    );

    // A dirty target file: committing it would carry an edit this command did
    // not make under a message naming one secret.
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let edited = format!("{}hand edit\n", fixture.read(ALICE_FILE));
    fixture.write(ALICE_FILE, &edited);
    let refused = fixture
        .set("alice", "api-token", "CANARY-dirty")
        .expect_refusal("a dirty target file");
    refused.says("uncommitted changes");
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "api-token"], "x")
            .refusal_code(),
    );
    fixture.git(&["checkout", "--", ALICE_FILE]);

    // Mid-merge and mid-rebase: a partial commit means something else there.
    let git_dir = fixture.git(&["rev-parse", "--absolute-git-dir"]);
    std::fs::write(format!("{git_dir}/MERGE_HEAD"), "").unwrap();
    let refused = fixture
        .set("alice", "api-token", "CANARY-merge")
        .expect_refusal("a run mid-merge");
    refused.says("mid-MERGE_HEAD");
    codes.push(
        fixture
            .run_graphical_with(&["set", "alice", "api-token"], "x")
            .refusal_code(),
    );
    std::fs::remove_file(format!("{git_dir}/MERGE_HEAD")).unwrap();

    std::fs::create_dir(format!("{git_dir}/rebase-merge")).unwrap();
    fixture
        .set("alice", "api-token", "CANARY-rebase")
        .expect_refusal("a run mid-rebase")
        .says("mid-rebase-merge");
    std::fs::remove_dir(format!("{git_dir}/rebase-merge")).unwrap();

    // An unrecognised subcommand names the set it accepts rather than failing
    // bare.
    let refused = fixture
        .run(&["frobnicate"])
        .expect_refusal("an unknown subcommand");
    refused.says("unknown subcommand");
    refused.says("adduser");
    codes.push(fixture.run_graphical(&["frobnicate"]).refusal_code());

    assert_eq!(
        codes,
        vec![
            "unknown_name",
            "no_creation_rule",
            "not_a_yaml_path",
            "empty_value",
            "unknown_user",
            "uncommitted_changes",
            "mid_operation",
            "unknown_subcommand",
        ],
        "each refusal condition has its own code"
    );
    assert_eq!(
        codes.iter().collect::<BTreeSet<_>>().len(),
        codes.len(),
        "two conditions share a code"
    );
    assert_eq!(fixture.status(), "", "a refusal left the tree dirty");
}

/// A file whose recipients have drifted from the audience declared for it is
/// refused before the rename, in both directions.
///
/// `sops set` on an existing file reuses that file's own recipient metadata, so
/// a value minted into a drifted file would be wrapped for the audience that
/// used to be — and committed, which hands a removed reader a value minted after
/// their removal straight out of git history.
#[test]
fn recipient_drift_is_refused_before_anything_is_written() {
    let fixture = Fixture::new();
    let stranger = fixture.new_recipient();

    fixture.encrypt_to(
        ALICE_FILE,
        &[&fixture.alice, &stranger],
        "api-token: \"fixture-value-for-api-token\"\n",
    );
    fixture.git(&["add", "--", ALICE_FILE]);
    fixture.git(&[
        "commit",
        "-q",
        "-m",
        "fixture: recipients drifted from the declared audience",
    ]);
    assert!(
        fixture.read(ALICE_FILE).contains(&stranger),
        "the fixture file is not actually drifted"
    );

    let head_before = fixture.head();
    let document_before = fixture.read(ALICE_FILE);

    let refused = fixture
        .set("alice", "api-token", "CANARY-DRIFT-abcdef")
        .expect_refusal("a value minted into a drifted file");
    refused.says(&stranger);
    refused.says(ALICE_FILE);
    refused.says("safix fix");

    // The whole claim: the run left nothing behind. A refusal that had already
    // renamed the scratch file into place would fail here while its message
    // still read correctly.
    assert_eq!(fixture.head(), head_before, "the refusal made a commit");
    assert_eq!(
        fixture.read(ALICE_FILE),
        document_before,
        "the refusal rewrote the target file"
    );
    assert_eq!(fixture.status(), "", "the refusal left the tree dirty");
    assert!(
        fixture.scratch_files().is_empty(),
        "a scratch file was left beside the target"
    );
    assert!(
        fixture.holds_anywhere("CANARY-DRIFT-abcdef").is_none(),
        "the refused value survived"
    );

    // The other direction, and the other write path: a file that does not exist
    // yet takes its recipients from `.sops.yaml`, so the drift that reaches it
    // is a stale creation rule rather than stale metadata. Judging the file
    // already in place would miss this arm entirely — there is no file in place.
    fixture.write_policy(&["alice"]);
    fixture.git(&["add", "--", ".sops.yaml"]);
    fixture.git(&[
        "commit",
        "-q",
        "-m",
        "fixture: creation rule narrower than the declared audience",
    ]);

    let head_before = fixture.head();
    fixture
        .set("alice", "wifi-psk", "CANARY-narrowed")
        .expect_refusal("a value minted into a file one of its audience cannot open")
        .says(&fixture.bob);

    assert!(
        !fixture.exists(SHARED_FILE),
        "the refused creation left the file behind"
    );
    assert!(
        !fixture.exists("secrets/safix/shared/alice,bob"),
        "the refused creation left the audience directory behind"
    );
    assert!(
        !fixture.exists("secrets/safix/shared"),
        "the refused creation left the shared/ parent behind"
    );
    assert_eq!(fixture.head(), head_before, "the refusal made a commit");
    assert_eq!(fixture.status(), "", "the refusal left the tree dirty");

    // Repaired, the same set goes through. `sops updatekeys` is what `safix fix`
    // runs, and the rule grants alice alone, so it drops the extra identity.
    fixture.write_policy(&["alice", "bob"]);
    fixture.git(&["add", "--", ".sops.yaml"]);
    fixture.git(&[
        "commit",
        "-q",
        "-m",
        "fixture: creation rule back in step with the audience",
    ]);
    fixture.updatekeys(ALICE_FILE);
    fixture.git(&["add", "--", ALICE_FILE]);
    fixture.git(&[
        "commit",
        "-q",
        "-m",
        "fixture: re-wrapped to the declared audience",
    ]);
    assert!(
        !fixture.read(ALICE_FILE).contains(&stranger),
        "the re-wrap did not drop the extra recipient"
    );

    let head_before = fixture.head();
    fixture
        .set("alice", "api-token", "CANARY-after-rewrap")
        .expect_success("the set after the drift was repaired");
    assert_ne!(fixture.head(), head_before, "the repaired set committed");
    assert_eq!(
        fixture.value(ALICE_FILE, "api-token"),
        "CANARY-after-rewrap",
        "the repaired set did not store the value"
    );
}

/// Another path's staged change survives the run staged and uncommitted.
///
/// An unscoped commit would sweep it into a commit whose message names one
/// secret, and an unscoped emptiness test would read it as this command's own
/// work and commit on a run that wrote nothing.
#[test]
fn a_staged_bystander_survives_the_run_and_does_not_make_it_commit() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);

    fixture.write("unrelated.txt", "unrelated work in progress\n");
    fixture.git(&["add", "--", "unrelated.txt"]);

    fixture
        .set("alice", "api-token", "CANARY-scoped")
        .expect_success("the scoped set");

    assert_eq!(
        fixture.paths_in("HEAD"),
        vec![
            ALICE_FILE.to_owned(),
            "state/safix/definitions/alice/api-token.stamps".to_owned(),
        ],
        "the commit reached beyond the target and its stamp"
    );
    assert_eq!(
        fixture.staged(),
        vec!["unrelated.txt".to_owned()],
        "the unrelated staging did not survive"
    );
    assert_eq!(
        fixture.read("unrelated.txt"),
        "unrelated work in progress\n",
        "the unrelated file's content was disturbed"
    );

    let head_before = fixture.head();
    fixture
        .set("alice", "api-token", "CANARY-scoped")
        .expect_success("the scoped re-run");
    assert_eq!(
        fixture.head(),
        head_before,
        "an unrelated staged path made the idempotent re-run commit"
    );
}

/// An interrupted run and a failing backend both leave the tree as they found
/// it, and the value nowhere on disk.
#[test]
fn an_aborted_run_leaves_no_file_no_scratch_and_no_value() {
    let fixture = Fixture::new();

    // A SIGINT while the prompt is waiting. Standard input is a pipe nobody
    // writes to, so the read blocks until the signal arrives, and the exit
    // status is what tells an interrupted run from one that ran out of input.
    // The signal is sent once the run has made its candidate and is waiting.
    let interrupted = fixture.interrupt_when(
        &|pid| fixture.waiting_with_a_candidate(pid),
        rustix::process::Signal::INT,
        Addressee::Group,
        &["set", "alice", "wifi-psk"],
        "",
        &[],
    );
    assert_eq!(interrupted.code, Some(130), "the run was not interrupted");

    assert!(
        !fixture.exists(SHARED_FILE),
        "the interrupted run left a partial file behind"
    );
    assert!(
        fixture.scratch_files().is_empty(),
        "the interrupted run left a scratch file behind"
    );
    // `mkdir -p` creates two levels for a first shared audience, so both go.
    assert!(
        !fixture.exists("secrets/safix/shared/alice,bob"),
        "the interrupted run left the audience directory behind"
    );
    assert!(
        !fixture.exists("secrets/safix/shared"),
        "the interrupted run left the shared/ parent behind"
    );
    assert_eq!(
        fixture.status(),
        "",
        "the interrupted run left the tree dirty"
    );

    // A backend that fails after the value has been read. The value is a canary
    // and must appear nowhere on disk; the target file must be untouched so the
    // next run retries rather than finding a half-written one.
    fixture.make_sops_file(ALICE_FILE, &["api-token", "bystander-one"]);
    let before = fixture.ciphertext_lines(ALICE_FILE);
    fixture
        .run_env(
            &["set", "alice", "api-token"],
            Some("CANARY-LEAK-abcdef\nCANARY-LEAK-abcdef\n"),
            &[("SAFIX_SOPS", "false")],
        )
        .expect_refusal("a failing backend");

    assert!(
        fixture.holds_anywhere("CANARY-LEAK-abcdef").is_none(),
        "the value survived the aborted run"
    );
    assert_eq!(
        fixture.ciphertext_lines(ALICE_FILE),
        before,
        "the failing backend still moved the target key"
    );
    assert!(
        fixture.scratch_files().is_empty(),
        "a scratch file was left beside the target"
    );
    assert_eq!(fixture.status(), "", "the failed run left the tree dirty");
}

/// A value's stamp record lands in the same commit as the value, and a later
/// write of a different value moves `updated` alone.
///
/// The record is read out of the committed line rather than through the
/// runtime's own reader, and the two dates are compared to the clock the test
/// itself reads, so a record written from a fixed number or from the wrong
/// field would fail here. `created` staying put across the rotation is the
/// claim the picker's `Created` column rests on: a rotation is a new value for
/// an entry that has existed since its first write, not a new entry.
#[test]
fn a_set_stamps_the_value_in_the_same_commit_and_a_rotation_moves_updated_alone() {
    /// Where the fixture's own `api-token` records its dates: alice's entry,
    /// keyed by its owner under the default generator-record root.
    const STAMP: &str = "state/safix/definitions/alice/api-token.stamps";

    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token", "bystander-one"]);

    assert_eq!(
        fixture.stamps_of(STAMP),
        None,
        "the entry carries a stamp before anything was written to it"
    );

    let before = seconds_now();
    fixture
        .set("alice", "api-token", "CANARY-stamped-v1")
        .expect_success("the first set");
    let after = seconds_now();

    assert_eq!(
        fixture.paths_in("HEAD"),
        vec![ALICE_FILE.to_owned(), STAMP.to_owned()],
        "the stamp rode the commit the value rode"
    );
    let (created, updated) = fixture
        .stamps_of(STAMP)
        .expect("the first set wrote a stamp");
    assert_eq!(created, updated, "a first write dates both stamps alike");
    assert!(
        (before..=after).contains(&created),
        "the stamp {created} is outside the window [{before}, {after}] the run happened in"
    );
    assert_eq!(
        fixture.status(),
        "",
        "the stamped write left the tree dirty"
    );

    // A second later, so a moved `updated` is distinguishable from an unmoved
    // one: the record's resolution is one second, and a rotation inside the
    // same second would leave both readings equal whether or not the write
    // stamped anything.
    std::thread::sleep(Duration::from_millis(1_100));
    let rotated = seconds_now();
    fixture
        .set("alice", "api-token", "CANARY-stamped-v2")
        .expect_success("the rotation");

    let (created_again, updated_again) = fixture
        .stamps_of(STAMP)
        .expect("the rotation kept the stamp");
    assert_eq!(
        created_again, created,
        "the rotation reminted `created` rather than leaving the entry's first write where it was"
    );
    assert!(
        updated_again >= rotated && updated_again > updated,
        "`updated` did not move with the rotation: {updated} -> {updated_again}"
    );
    assert_eq!(
        fixture.paths_in("HEAD"),
        vec![ALICE_FILE.to_owned(), STAMP.to_owned()],
        "the rotation's commit is the value and its stamp"
    );

    // Re-setting the identical value changes nothing, so it stamps nothing:
    // `updated` dates the last change to a value rather than the last run of
    // the command, and a stamp moved here would put a commit holding nothing
    // but bookkeeping into the history.
    let head = fixture.head();
    std::thread::sleep(Duration::from_millis(1_100));
    fixture
        .set("alice", "api-token", "CANARY-stamped-v2")
        .expect_success("the idempotent re-run")
        .says("unchanged");
    assert_eq!(fixture.head(), head, "the unchanged re-run committed");
    assert_eq!(
        fixture.stamps_of(STAMP),
        Some((created, updated_again)),
        "the unchanged re-run moved a stamp"
    );
    assert_eq!(
        fixture.status(),
        "",
        "the unchanged re-run left the tree dirty"
    );
}

#[test]
fn raw_age_extras_rewrap_under_their_covering_audience() {
    let mut fixture = Fixture::new();
    let extra = "secrets/safix/users/alice/extra.age";
    fixture.govern_extra(extra);
    let ciphertext = fixture.repo.join(extra);
    std::fs::create_dir_all(ciphertext.parent().unwrap()).unwrap();
    let mut encrypt = harness::confined("age")
        .args(["--encrypt", "-r", &fixture.alice, "-o"])
        .arg(&ciphertext)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut encrypt.stdin.take().unwrap(), b"\x00\xff\xfeA\n").unwrap();
    assert!(encrypt.wait().unwrap().success());
    fixture.git(&["add", "--", extra]);
    fixture.git(&["commit", "-qm", "Add governed raw-age ciphertext"]);

    fixture
        .run(&["fix", "--yes"])
        .expect_success("rewrapping an extra raw-age file");

    let configured = fixture.command(&[]);
    let identity = configured
        .get_envs()
        .find(|(name, _)| *name == "SOPS_AGE_KEY_FILE")
        .and_then(|(_, value)| value)
        .unwrap();
    let opened = harness::confined("age")
        .args(["--decrypt", "-i"])
        .arg(identity)
        .arg(ciphertext)
        .output()
        .unwrap();
    assert!(opened.status.success());
    assert_eq!(opened.stdout, b"\x00\xff\xfeA\n");
}

/// The wall clock in unix seconds, as the record writes it.
fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

/// A public output is refused by every verb that writes one value, before the
/// value is read, and leaves the repository as it was.
#[test]
fn a_public_output_is_refused_before_a_value_is_asked_for() {
    let public = "public/safix/users/alice/wg-public/value";
    let mut fixture = Fixture::new();
    fixture.seed_generator(
        "wg-private",
        ALICE_FILE,
        &["wg-public"],
        &json!({
            "script": "", "network": false, "runtimeInputs": [],
            "prompts": {}, "dependencies": [], "files": { "wg-public": { "secret": false } },
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture.seed_public_output("wg-public", public);
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let status = fixture.git(&["status", "--porcelain"]);

    // An empty standard input would be `safix::empty_value` had it been read.
    let unminted = fixture.run_env(&["set", "alice", "wg-public"], Some(""), &[]);
    assert_eq!(unminted.code, Some(1));
    unminted.says(&format!("its value is plaintext at {public}"));
    unminted.says("safix generate alice wg-private");

    fixture.write(public, "minted");
    let editor = [("EDITOR", "false")];
    for arguments in [
        ["set", "alice", "wg-public"],
        ["edit", "alice", "wg-public"],
    ] {
        let refused = fixture.run_env(&arguments, Some(""), &editor);
        assert_eq!(refused.code, Some(1), "{arguments:?}");
        refused.says("safix generate --regenerate alice wg-private");
    }
    std::fs::remove_file(fixture.repo.join(public)).unwrap();
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(fixture.git(&["status", "--porcelain"]), status);
    assert!(!fixture.exists(ALICE_FILE), "a document was written");
}

#[test]
fn a_project_entered_through_a_link_finds_its_creation_rules() {
    let fixture = Fixture::new();
    let link = fixture.work.join("linked-project");
    std::os::unix::fs::symlink(&fixture.repo, &link).unwrap();
    let shell = [("PWD", link.to_str().unwrap())];
    for value in ["first", "second"] {
        fixture
            .run_env(&["set", "alice", "wifi-psk"], Some(value), &shell)
            .expect_success("set through a link");
        assert_eq!(fixture.value(SHARED_FILE, "wifi-psk"), value);
    }
}
