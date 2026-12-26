//! Derived values across people, tags, intermediary entries, and the removal
//! of generated files no declaration names.
//!
//! The cross-person tests run script generators and so need the sandbox; the
//! rest run under a declaration file with typed generators, which mint in the
//! process and need no nix.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run, SHARED_FILE};
use serde_json::{Value, json};

const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

// ── across people ──────────────────────────────────────────────────────────

/// A script generator reading its dependencies, writing one output.
fn script(script: &str, dependencies: &[&str]) -> Value {
    json!({
        "script": script,
        "network": false,
        "runtimeInputs": ["coreutils"],
        "prompts": {}, "dependencies": dependencies, "files": {},
        "share": false, "validation": null, "description": null,
    })
}

/// alice mints a secret `seed` and a public half `seed-pub`; bob's `derived`,
/// in the file both can open, reads alice's public half as
/// `alice/seed-pub`.
fn public_across(fixture: &mut Fixture) {
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "seed",
        ALICE_FILE,
        &["seed-pub"],
        &json!({
            "script": "printf 'seed' > \"$out/seed\"; date +%s%N > \"$out/seed-pub\"",
            "network": false,
            "runtimeInputs": ["coreutils"],
            "prompts": {}, "dependencies": [],
            "files": { "seed-pub": { "secret": false } },
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture.seed_public_output("seed-pub", "public/safix/users/alice/seed-pub/value");
    fixture.seed_generator_as(
        "bob",
        "derived",
        SHARED_FILE,
        &[],
        &script(
            "printf 'from-%s' \"$(cat \"$in/alice/seed/seed-pub\")\" > \"$out/derived\"",
            &["alice/seed-pub"],
        ),
    );
}

/// bob's generator reads alice's public output at `$in/<owner>/<producer>/`,
/// out of the clear file rather than through sops, and with no identity of
/// alice's: the public half has no ciphertext to open.
#[test]
fn a_generator_reads_another_persons_public_output() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    public_across(&mut fixture);
    fixture
        .run(&["generate", "alice"])
        .expect_success("alice mints");
    let published = fixture.public_value("public/safix/users/alice/seed-pub/value");
    fixture
        .run(&["generate", "bob", "derived"])
        .expect_success("bob derives from alice's public half");
    assert_eq!(
        fixture.value(SHARED_FILE, "derived"),
        format!("from-{}", published.trim_end())
    );
}

/// A rotation of alice's value names bob's generator that read it, with the
/// command that re-derives it, and runs none of bob's: those writes are bob's.
#[test]
fn a_rotation_names_another_persons_dependents_and_runs_none() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    public_across(&mut fixture);
    fixture
        .run(&["generate", "alice"])
        .expect_success("alice mints");
    fixture
        .run(&["generate", "bob", "derived"])
        .expect_success("bob derives");
    let derived = fixture.value(SHARED_FILE, "derived");

    let rotated = fixture
        .run(&["generate", "--regenerate", "--yes", "alice", "seed"])
        .expect_success("alice rotates");
    rotated.says("    safix generate --regenerate bob derived\n");
    assert_eq!(
        fixture.value(SHARED_FILE, "derived"),
        derived,
        "bob's value was re-derived by alice's run"
    );
}

/// `check` dates bob's derivation off alice's stamp: a public half alice
/// wrote after bob derived from it reports bob's generator stale.
#[test]
fn a_dependency_on_another_persons_output_is_dated_off_their_stamp() {
    let mut fixture = Fixture::new();
    public_across(&mut fixture);
    fixture.stamp("bob", "derived", 1_000);
    fixture.stamp("alice", "seed-pub", 2_000);
    let stale = fixture.run(&["check", "bob"]);
    stale.says("    safix generate --regenerate bob derived\n");

    fixture.stamp("alice", "seed-pub", 500);
    fixture
        .run(&["check", "bob"])
        .silent_about("--regenerate bob derived");
}

/// A grantee's run never mints what it was granted: the granted entry's
/// generator rides on its placement, and is alice's to run. Drill: answering
/// the granted generator as bob's producer turns this into a run that writes
/// alice's value.
#[test]
fn a_grantee_cannot_run_the_owners_generator() {
    let mut fixture = Fixture::new();
    fixture.seed_generator(
        "token",
        SHARED_FILE,
        &[],
        &script("printf t > \"$out/token\"", &[]),
    );
    fixture.grant("alice", "token", "bob");
    let head = fixture.head();
    let refused = fixture
        .run_graphical_env(&["generate", "bob", "token"], &[])
        .expect_refusal("bob running alice's generator");
    assert_eq!(
        refused.refusal_code(),
        "no_generator",
        "{}",
        refused.combined()
    );
    assert_eq!(fixture.head(), head, "a refused run committed");
    names_the_owner(&fixture.run(&["generate", "bob", "token"]));
    names_the_owner(&fixture.run(&["rotate", "--yes", "bob", "token"]));
}

/// The refusal of a granted entry's generator names alice, whose it is, and
/// her commands, and nothing that would replace her value by hand.
fn names_the_owner(refused: &Run) {
    refused.says("'token' is generated by alice, who granted it to bob");
    refused.says("    safix generate alice token\n");
    refused.says("    safix generate --regenerate alice token\n");
    refused.silent_about("safix set");
}

// ── under a declaration file ──────────────────────────────────────────────

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_env(arguments, None, &[NO_NIX])
}

fn refused(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_graphical_env(arguments, &[NO_NIX])
}

fn declare(fixture: &Fixture, entries: &str) {
    let declarations = format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n[users.alice]\nrecipient = \"{}\"\n\n[profiles.default]\n{entries}\n",
        fixture.alice
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(fixture, "declare in safix.toml");
    run(fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(fixture, "policy");
}

fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    declare(&fixture, entries);
    fixture
}

fn stdout(run: &Run) -> String {
    String::from_utf8(run.stdout.clone()).unwrap()
}

/// alice's generated `token`, granted to the person named here.
fn granted_to(fixture: &Fixture, grantee: &str, entry: &str) {
    let declarations = format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n[users.alice]\nrecipient = \"{}\"\n\n[users.{grantee}]\nrecipient = \"{}\"\n\n[rotation.hourly]\nevery = \"1h\"\n\n[profiles.default]\n{entry}\n",
        fixture.alice, fixture.bob
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(fixture, "declare in safix.toml");
    run(fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(fixture, "policy");
}

/// Under a declaration file as under nix, a grantee's `generate` names the
/// owner's command. `safix set` by the grantee stays what it is for the owner:
/// a write of the one value both hold, dated in the one stamp record they
/// share, so nothing derived from it goes unreported.
#[test]
fn a_grantee_is_sent_to_the_owner_and_shares_the_owners_stamp() {
    let fixture = Fixture::new();
    granted_to(
        &fixture,
        "bob",
        "TOKEN = { held_by = \"alice\", shared_with = [\"bob\"], type = \"hex\", generate = { bytes = 8 } }",
    );
    let refusal = refused(&fixture, &["generate", "bob", "token"])
        .expect_refusal("bob running alice's generator");
    assert_eq!(
        refusal.refusal_code(),
        "no_generator",
        "{}",
        refusal.combined()
    );
    names_the_owner(&run(&fixture, &["generate", "bob", "token"]));

    run(&fixture, &["generate", "alice", "token"]).expect_success("alice mints");
    fixture
        .run_env(&["set", "bob", "token"], Some("by-hand"), &[NO_NIX])
        .expect_success("bob sets the value both hold");
    let held = run(&fixture, &["get", "alice", "token"]).expect_success("alice reads it");
    assert_eq!(held.stdout, b"by-hand");
    let stamps = fixture.git(&["ls-files", "--", "state/safix/definitions/**/token.stamps"]);
    assert_eq!(
        stamps.trim(),
        "state/safix/definitions/alice/token.stamps",
        "the value both hold is dated in more than one record"
    );
}

/// A grantee whose name sorts before the owner's does not stand in for the
/// owner: `check` and `rotate --due` name alice, and a rotation narrowed to
/// the grantee lists alice's command rather than `safix set`.
///
/// Drill: attributing a shared deadline to whichever holder is met first lists
/// `safix set aaron token` and mints nothing.
#[test]
fn an_overdue_granted_value_is_the_owners_to_rotate() {
    let fixture = Fixture::new();
    granted_to(
        &fixture,
        "aaron",
        "TOKEN = { held_by = \"alice\", shared_with = [\"aaron\"], type = \"hex\", rotation = \"hourly\", generate = { bytes = 8 } }",
    );
    let absent = run(&fixture, &["check"]);
    absent.says("safix generate alice token");
    absent.silent_about("aaron token");

    run(&fixture, &["generate", "alice", "token"]).expect_success("alice mints");
    let record = "state/safix/definitions/alice/token.stamps";
    assert!(fixture.repo.join(record).is_file(), "no record at {record}");
    std::fs::write(fixture.repo.join(record), "v1 created=1000 updated=1000\n").unwrap();
    commit(&fixture, "an old value");

    let due = run(&fixture, &["check"]);
    due.says("safix rotate alice token");
    due.silent_about("safix set");

    let narrowed = run(&fixture, &["rotate", "--due", "--yes", "aaron"])
        .expect_success("a rotation narrowed to the grantee");
    narrowed.says("    safix generate --regenerate alice token");
    narrowed.silent_about("safix set");

    let before = run(&fixture, &["get", "alice", "token"]).stdout;
    run(&fixture, &["rotate", "--due", "--yes"]).expect_success("a whole rotation");
    assert_ne!(
        run(&fixture, &["get", "alice", "token"]).stdout,
        before,
        "alice's overdue value was not minted again"
    );
}

const INTERMEDIARY: &str = "SEED = { held_by = \"alice\", type = \"hex\", intermediary = true, generate = { bytes = 8 } }\n\
     URL = { composed = \"x-${SEED}\" }\n\
     OTHER = { held_by = \"alice\", type = \"hex\", generate = { bytes = 8 } }";

/// An intermediary is read by a composed value and selected by nothing:
/// `run --all` and `env --all` leave it out, and naming it is refused.
#[test]
fn an_intermediary_reaches_a_composed_value_and_no_delivery() {
    let fixture = declared(INTERMEDIARY);
    run(&fixture, &["generate", "alice"]).expect_success("mint");
    let seed = fixture.value("secrets/safix/users/alice/secrets.yaml", "seed");

    let delivered = run(
        &fixture,
        &[
            "run",
            "--all",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"${SEED-absent}\" \"$URL\" \"${OTHER:+set}\"",
        ],
    )
    .expect_success("run --all");
    assert_eq!(stdout(&delivered), format!("absent|x-{seed}|set"));

    let printed =
        run(&fixture, &["env", "--all", "--format", "dotenv"]).expect_success("env --all");
    let text = stdout(&printed);
    assert!(!text.contains("SEED="), "{text}");
    assert!(text.contains("URL="), "{text}");

    let named = refused(&fixture, &["run", "--only", "seed", "--", "true"])
        .expect_refusal("naming an intermediary");
    assert_eq!(
        named.refusal_code(),
        "intermediary_not_delivered",
        "{}",
        named.combined()
    );

    run(&fixture, &["get", "alice", "seed"]).expect_success("get still reads it");
}

const TAGGED: &str = "WEB = { held_by = \"alice\", type = \"hex\", generate = { bytes = 8, tags = [\"web\"] } }\n\
     DB = { held_by = \"alice\", type = \"hex\", generate = { bytes = 8, tags = [\"db\"] } }";

/// `--tag` runs the tagged generators and no other.
#[test]
fn a_tag_selects_its_generators_alone() {
    let fixture = declared(TAGGED);
    run(&fixture, &["generate", "--tag", "web", "alice"]).expect_success("the web tag");
    let file = "secrets/safix/users/alice/secrets.yaml";
    assert_eq!(fixture.value(file, "web").len(), 16);
    assert!(
        !fixture
            .repo
            .join("state/safix/definitions/alice/db.stamps")
            .exists(),
        "the db generator ran under --tag web"
    );
}

/// A tag nothing carries is refused with the tags that are carried, and a
/// tag with a name is a usage error rather than one selection losing.
#[test]
fn an_unknown_tag_is_refused_and_writes_nothing() {
    let fixture = declared(TAGGED);
    let head = fixture.head();
    let unknown =
        refused(&fixture, &["generate", "--tag", "wbe", "alice"]).expect_refusal("a misspelt tag");
    assert_eq!(
        unknown.refusal_code(),
        "unknown_tag",
        "{}",
        unknown.combined()
    );
    unknown.says("'wbe'").says("  - db\n").says("  - web\n");
    assert_eq!(fixture.head(), head);

    let both = refused(&fixture, &["generate", "--tag", "web", "alice", "web"])
        .expect_refusal("a tag and a name");
    assert_eq!(both.refusal_code(), "usage", "{}", both.combined());
}

/// A removed declaration leaves its records behind; `check` reports each,
/// `prune` refuses to remove them without a confirmation, and with `--yes`
/// removes exactly those in one commit and nothing a declaration names.
#[test]
fn prune_removes_only_the_generated_files_no_declaration_names() {
    let fixture = declared(TAGGED);
    run(&fixture, &["generate", "alice"]).expect_success("mint both");
    let kept = "state/safix/definitions/alice/web.stamps";
    let orphan = "state/safix/definitions/alice/db.stamps";
    assert!(fixture.repo.join(orphan).is_file());

    declare(
        &fixture,
        "WEB = { held_by = \"alice\", type = \"hex\", generate = { bytes = 8, tags = [\"web\"] } }",
    );
    let report = run(&fixture, &["check"]);
    report.says(orphan).says("safix prune");

    let head = fixture.head();
    let declined = refused(&fixture, &["prune"]).expect_refusal("prune with no terminal");
    assert!(
        fixture.repo.join(orphan).is_file(),
        "{}",
        declined.combined()
    );
    assert_eq!(fixture.head(), head);

    run(&fixture, &["prune", "--yes"]).expect_success("prune --yes");
    assert!(!fixture.repo.join(orphan).exists());
    assert!(
        !fixture
            .repo
            .join("state/safix/definitions/alice/db")
            .exists()
    );
    assert!(fixture.repo.join(kept).is_file());
    assert_eq!(
        fixture
            .git(&["rev-list", "--count", &format!("{head}..HEAD")])
            .trim(),
        "1",
        "the removal is one commit"
    );
    run(&fixture, &["check"]).silent_about("safix prune");
}
