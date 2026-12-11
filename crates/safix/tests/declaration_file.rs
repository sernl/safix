//! A repository that declares in `safix.toml` rather than in a flake.
//!
//! Every run here resolves its declarations with the resolver built into
//! `safix`; where a test says no nix is run, `SAFIX_NIX` names a program that
//! does not exist, so an evaluation would be a refusal rather than a stub's
//! answer.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository with `safix.toml` declaring alice and bob, a required token in
/// two profiles, and an optional level with a default; the policy is written by
/// `fix` and everything is committed.
fn declared() -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ description = \"token\", held_by = \"alice\" }}\n\
         LOG_LEVEL = {{ held_by = \"alice\", default = \"lvl-canary-9\" }}\n\
         \n\
         [profiles.production]\n\
         API_TOKEN = {{ description = \"production token\" }}\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix writes the policy the declaration file implies");
    commit(&fixture, "policy");
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

/// The first word of every line `list` prints: the names it reports.
fn listed(run: &Run) -> Vec<String> {
    run.output()
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn profile_selects_the_placement_for_set_and_get() {
    let fixture = declared();
    run(
        &fixture,
        &["set", "alice", "api_token"],
        Some("development"),
    )
    .expect_success("set in the default profile");
    run(
        &fixture,
        &["--profile", "production", "set", "alice", "api_token"],
        Some("production"),
    )
    .expect_success("set in the production profile");

    let default = run(&fixture, &["get", "alice", "api_token"], None).expect_success("get");
    assert_eq!(default.stdout, b"development");
    let production = fixture
        .run_env(
            &["get", "alice", "api_token"],
            None,
            &[NO_NIX, ("SAFIX_PROFILE", "production")],
        )
        .expect_success("get through SAFIX_PROFILE");
    assert_eq!(production.stdout, b"production");

    // The placement is the entry name with the profile appended, so the bare
    // placement name of another profile is not a way around the selection.
    let both = listed(&run(&fixture, &["list", "alice"], None).expect_success("list"));
    assert!(both.iter().any(|name| name == "api_token"), "{both:?}");
    assert!(
        both.iter().any(|name| name == "api_token--production"),
        "{both:?}"
    );
    let narrowed = listed(
        &run(
            &fixture,
            &["--profile", "production", "list", "alice"],
            None,
        )
        .expect_success("list in one profile"),
    );
    assert!(
        narrowed.iter().any(|name| name == "api_token--production"),
        "{narrowed:?}"
    );
    assert!(
        !narrowed.iter().any(|name| name == "api_token"),
        "{narrowed:?}"
    );
}

#[test]
fn an_undeclared_profile_is_refused() {
    let fixture = declared();
    let refused = fixture
        .run_graphical(&["--profile", "staging", "list", "alice"])
        .expect_refusal("an undeclared profile");
    assert!(
        refused.refusal_code().starts_with("unknown_profile"),
        "{}",
        refused.stderr
    );
    refused.says("production");
}

#[test]
fn nix_editing_verbs_refuse_and_print_the_toml() {
    let fixture = declared();
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let carol = fixture.bob.clone();
    let verbs: [&[&str]; 6] = [
        &["adduser", "carol", &carol],
        &["group", "add", "ops", "alice"],
        &["rotation", "set", "alice", "api_token", "monthly"],
        &["rotation", "unset", "alice", "api_token"],
        &[
            "upload",
            "host",
            "--directory",
            "/nonexistent",
            "--identity",
            "/nonexistent",
        ],
        &["enroll", "alice"],
    ];
    let card = fixture.card_env();
    let card: Vec<(&str, &str)> = card
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    for arguments in verbs {
        let refused = fixture
            .run_graphical_env(arguments, &card)
            .expect_refusal(&arguments.join(" "));
        assert!(
            refused.refusal_code().starts_with("needs_nix"),
            "{}: {}",
            arguments.join(" "),
            refused.stderr
        );
        assert_eq!(
            fixture.git(&["rev-parse", "HEAD"]),
            head,
            "{}",
            arguments.join(" ")
        );
        assert_eq!(
            fixture.git(&["status", "--porcelain"]),
            "",
            "{}",
            arguments.join(" ")
        );
    }
    // The plain reporter, which does not wrap, so the snippet reads as written.
    let adduser = run(&fixture, &["adduser", "carol", &carol], None).expect_refusal("adduser");
    adduser.says("[users.carol]");
    adduser.says(&format!("recipient = \"{carol}\""));
}

#[test]
fn no_nix_is_invoked_under_a_declaration_file() {
    let fixture = declared();
    run(&fixture, &["set", "alice", "api_token"], Some("value")).expect_success("set");
    run(&fixture, &["get", "alice", "api_token"], None).expect_success("get");
    run(&fixture, &["list", "alice"], None).expect_success("list");
    run(&fixture, &["check"], None);
    run(&fixture, &["fix", "--yes"], None).expect_success("fix");
}

#[test]
fn check_judges_requiredness_per_profile() {
    let fixture = declared();
    let missing = run(&fixture, &["check"], None).expect_refusal("check with nothing set");
    missing.says("api_token");

    run(&fixture, &["set", "alice", "api_token"], Some("one")).expect_success("set");
    let production_missing =
        run(&fixture, &["check"], None).expect_refusal("check with the production token unset");
    production_missing.says("api_token--production");

    // With the production profile selected, the default profile's names are
    // not reported, and its own unset token still fails the run.
    let narrowed = run(&fixture, &["--profile", "production", "check"], None)
        .expect_refusal("check in production");
    narrowed.says("api_token--production");
    narrowed.silent_about("'api_token' ");

    run(
        &fixture,
        &["--profile", "production", "set", "alice", "api_token"],
        Some("two"),
    )
    .expect_success("set in production");
    let optional =
        run(&fixture, &["check"], None).expect_success("the optional level does not fail the run");
    optional.says("log_level");
    optional.says("is optional");
    optional.silent_about("lvl-canary-9");
}

#[test]
fn presence_groups_are_judged_by_their_mode() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         GITHUB_TOKEN = {{ required = {{ exactly_one = \"forge\" }} }}\n\
         GITLAB_TOKEN = {{ required = {{ exactly_one = \"forge\" }} }}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix");
    commit(&fixture, "policy");

    let none = run(&fixture, &["check"], None).expect_refusal("no member present");
    none.says("forge");

    run(&fixture, &["set", "alice", "github_token"], Some("one")).expect_success("set");
    let one = run(&fixture, &["check"], None).expect_success("exactly one member present");
    one.silent_about("forge");

    run(&fixture, &["set", "alice", "gitlab_token"], Some("two")).expect_success("set");
    let both = run(&fixture, &["check"], None).expect_refusal("two members present");
    both.says("forge");
}

/// Every message that names where a declaration is written names the
/// declaration file, never `flake.safix`.
#[test]
fn messages_name_the_declaration_file_not_the_flake() {
    let fixture = declared();
    let cases: [(&[&str], &str); 3] = [
        (
            &["get", "carol", "api_token"],
            "the [users] tables of safix.toml",
        ),
        (&["get", "alice", "nope"], "[users.alice] in safix.toml"),
        (
            &["check"],
            "[users.alice] in safix.toml declares 'api_token'",
        ),
    ];
    for (arguments, says) in cases {
        let refused = run(&fixture, arguments, None).expect_refusal(&arguments.join(" "));
        refused.says(says);
        refused.silent_about("flake.safix");
    }

    let empty = run(&fixture, &["list", "bob"], None).expect_success("list of nobody's");
    empty.says("[users.bob] in safix.toml holds no secret.");
}

#[test]
fn no_default_user_names_the_declaration_file() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         TOKEN = {{ carried_by = [\"alice\", \"bob\"] }}\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    let nobody = fixture
        .run_env(&["get", "token"], None, &[NO_NIX, ("USER", "zed")])
        .expect_refusal("no default user");
    nobody.says("not declared in the [users] tables of safix.toml");
    nobody.silent_about("flake.safix");
}

/// The heading 0.4.0 wrote above the two anchoring rules, against the one
/// written now, as committed comment lines.
const PREVIOUS_HEADING: (&str, &str) = (
    "# ── path rules stay anchored at both ends ──\n\
     # Every rule is anchored at both ends, and each end guards against a different\n\
     # failure:\n",
    "# ── anchoring is load-bearing ──\n\
     # Anchoring survives every edit to the generator, in two independent ways:\n",
);

/// The passages 0.4.0 wrote in the header of a policy with anything but keyed
/// YAML, against the ones written now: two lines it let run past the width,
/// and the directory-wildcard sentence it was meant to replace and did not.
const PREVIOUS_EXTENDED: [(&str, &str); 3] = [
    (
        "# everyone the owner shares it with, each document belongs to exactly one\n\
         # audience, and each file gets one rule naming exactly that audience's\n\
         # recipients.\n",
        "# everyone the owner shares it with, each document belongs to exactly one audience, and\n\
         # each file gets one rule naming exactly that audience's recipients.\n",
    ),
    (
        "#   1. Every `path_regex` ends on its supported format's literal\n\
         #      extension. A rule that did not\n",
        "#   1. Every `path_regex` ends on its supported format's literal extension. A rule that did not\n",
    ),
    (
        "#      instead of silently inheriting a person's recipients. Only ordinary\n\
         #      keyed YAML uses the directory wildcard; other documents use exact file\n\
         #      rules. Raw .age rules declare recipients for the safix driver, not SOPS\n\
         #      operations. Raw age has no verifiable recipient roster.\n",
        "#      instead of silently inheriting a person's recipients. It is `[^/]*`\n\
         #      rather than one literal filename so that a file placed beside a person's\n\
         #      secrets rides the same custody instead of being stranded with no rule at\n\
         #      all.\n",
    ),
];

/// The lines of a policy that are not comments: what sops reads.
fn uncommented(policy: &str) -> Vec<&str> {
    policy
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

/// Commit the policy as 0.4.0 wrote it, then hold what an upgraded operator
/// sees: every verb but `check` works under it, `check` names it as drift
/// with `safix fix` as the remedy, and one `fix` writes the current policy by
/// changing comment lines alone, so no rule and no ciphertext moves.
fn previous_header_converges(fixture: &Fixture, passages: &[(&str, &str)]) {
    let path = fixture.repo.join(".sops.yaml");
    let current = std::fs::read_to_string(&path).unwrap();
    let mut previous = current.clone();
    for (now, then) in passages {
        assert_eq!(previous.matches(now).count(), 1, "{now}");
        previous = previous.replacen(now, then, 1);
    }
    assert_eq!(uncommented(&previous), uncommented(&current));
    std::fs::write(&path, &previous).unwrap();
    commit(fixture, "the policy 0.4.0 wrote");

    run(fixture, &["set", "alice", "api_token"], Some("value"))
        .expect_success("set under the previous header");
    commit(fixture, "value");
    let before = fixture.head();

    let read = run(fixture, &["get", "alice", "api_token"], None)
        .expect_success("get under the previous header");
    assert_eq!(read.stdout, b"value");
    run(fixture, &["list", "alice"], None).expect_success("list under the previous header");
    let drift = run(fixture, &["check"], None).expect_refusal("check under the previous header");
    drift.says(".sops.yaml differs from the policy");
    drift.says("safix fix");

    run(fixture, &["fix", "--yes"], None).expect_success("fix");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), current);
    assert_eq!(fixture.git(&["diff", "--name-only", &before]), ".sops.yaml");
    assert_eq!(
        fixture.git(&["ls-files", "--others", "--exclude-standard"]),
        ""
    );
    run(fixture, &["check"], None).silent_about(".sops.yaml differs");
}

#[test]
fn a_keyed_policy_with_the_previous_header_converges_in_one_fix() {
    let fixture = declared();
    previous_header_converges(&fixture, &[PREVIOUS_HEADING]);
}

#[test]
fn an_extended_policy_with_the_previous_header_converges_in_one_fix() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ held_by = \"alice\" }}\n\
         SETTINGS = {{ held_by = \"alice\", format = \"json\" }}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let mut passages = vec![PREVIOUS_HEADING];
    passages.extend(PREVIOUS_EXTENDED);
    previous_header_converges(&fixture, &passages);
}

/// A write whose identity opens nothing names the sops subcommand, its exit
/// status and the identity file it was given, or where safix looked when it
/// found none, and never the value it was asked to write.
#[test]
fn an_identity_that_opens_nothing_is_named_in_the_refusal() {
    let fixture = declared();
    run(&fixture, &["set", "alice", "api_token"], Some("one")).expect_success("set");
    commit(&fixture, "value");
    let config = fixture.work.join("config");
    let config = config.to_str().unwrap();
    let other = fixture.work.join("other-key.txt");
    harness::mint_identity(&other);
    let other = other.to_str().unwrap();

    let wrong = fixture
        .run_env(
            &["set", "alice", "api_token"],
            Some("two-canary-7"),
            &[
                NO_NIX,
                ("SOPS_AGE_KEY_FILE", other),
                ("XDG_CONFIG_HOME", config),
            ],
        )
        .expect_refusal("set with an identity that opens nothing");
    wrong.says("sops set exited with status 128");
    wrong.says(&format!("no identity in {other} opens"));
    wrong.silent_about("two-canary-7");

    let none = fixture
        .run_env(
            &["set", "alice", "api_token"],
            Some("two-canary-7"),
            &[
                NO_NIX,
                ("SOPS_AGE_KEY_FILE", ""),
                ("XDG_CONFIG_HOME", config),
            ],
        )
        .expect_refusal("set with no identity file");
    none.says("sops set exited with status 128");
    none.says("no identity file was found");
    none.says("$XDG_CONFIG_HOME/sops/age/keys.txt");
    none.silent_about("two-canary-7");
}
