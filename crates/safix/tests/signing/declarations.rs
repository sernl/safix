use super::{Project, fs};

#[test]
fn add_signs_the_new_generator_and_the_document_in_one_commit() {
    let p = Project::new();
    let before = p.fixture.head();
    let args = ["add", "alice", "session", "--type", "hex"];
    p.run(&args, None)
        .expect_refusal("approval requires a terminal");
    assert_eq!(p.fixture.head(), before);
    assert_eq!(p.fixture.status(), "");
    p.approve(&args);
    assert_eq!(p.fixture.git(&["rev-parse", "HEAD^"]), before);
    p.run(&["get", "alice", "session"], None)
        .expect_success("verify the new file and rules");
    p.run(&["get", "alice", "api_token"], None)
        .expect_success("the older value is still approved");
    edit(&p, |s| {
        s.replace("generate = true", "generate = { bytes = 7 }")
    });
    refuses(&p, &["rotate", "--yes", "alice", "session"], "generator");
}

fn edit(p: &Project, change: impl FnOnce(&str) -> String) {
    let path = p.fixture.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    let next = change(&original);
    assert_ne!(original, next);
    fs::write(path, next).unwrap();
    p.fixture.git(&["commit", "-qam", "adjust declaration"]);
}

fn refuses(p: &Project, args: &[&str], part: &str) {
    let head = p.fixture.head();
    let run = p.run(args, None);
    assert!(
        !run.succeeded() && run.stderr.contains(part) && run.stderr.contains("--declarations"),
        "{args:?}: status {:?}, expected review of {part}: {}",
        run.succeeded(),
        run.stderr
    );
    assert_eq!(p.fixture.head(), head);
}

#[test]
fn changed_composition_stops_delivery_but_not_unrelated_reads() {
    let p = Project::with_entries("SITE = { composed = 'https://one.example.org' }");
    edit(&p, |s| s.replace("one.example.org", "two.example.org"));
    p.run(&["get", "alice", "api_token"], None)
        .expect_success("unrelated read");
    refuses(&p, &["run", "--all", "alice", "--", "true"], "delivery");
    refuses(
        &p,
        &["env", "--all", "--format", "json", "alice"],
        "delivery",
    );
    refuses(&p, &["check"], "delivery");
}

#[test]
fn changed_generator_stops_before_minting() {
    let p =
        Project::with_entries("EXTRA = { type = 'password', generate = true, held_by = 'alice' }");
    edit(&p, |s| {
        s.replace("generate = true", "generate = { length = 48 }")
    });
    refuses(&p, &["generate", "alice", "extra"], "generator");
}

#[test]
fn a_directory_signer_can_use_but_not_change_an_approved_generator() {
    let mut p =
        Project::with_entries("EXTRA = { type = 'password', generate = true, held_by = 'alice' }");
    let (key, public) = p.fixture.signing_key("restricted");
    edit(&p, |s| {
        format!(
            "{s}\n[signing.signers.bob]\nkey = '{}'\ndirectories = ['secrets']\n",
            public.trim()
        )
    });
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("authorize a directory signer");
    p.key = key.display().to_string();
    let record = p.fixture.repo.join(".safix/declarations");
    let approved = fs::read(&record).unwrap();
    p.approve(&["generate", "alice", "extra"]);
    p.run(&["rotate", "--yes", "alice", "extra"], None)
        .expect_success("rotate with approved rules and readers");
    edit(&p, |s| {
        s.replace("generate = true", "generate = { length = 48 }")
    });
    refuses(&p, &["rotate", "alice", "extra"], "generator");
    assert_eq!(fs::read(&record).unwrap(), approved);
}

#[test]
fn removing_the_record_names_a_commit_and_cannot_restart_its_history() {
    let p = Project::new();
    let path = ".safix/declarations";
    let restore = p.fixture.git(&["log", "-1", "--format=%H", "--", path]);
    p.fixture.git(&["rm", "-q", path]);
    p.fixture.git(&["commit", "-qm", "remove approvals"]);
    p.approve(&["trust", "--forget"]);
    p.approve(&["trust"]);
    for args in [
        &["get", "alice", "api_token"][..],
        &["sign", "--declarations"],
    ] {
        let result = p.run(args, None);
        assert!(
            !result.succeeded() && result.stderr.contains(path) && result.stderr.contains(&restore),
            "{}",
            result.stderr
        );
    }
}

#[test]
fn local_trust_remembers_approvals_beyond_a_shallow_boundary() {
    let p = Project::new();
    let known = p.fixture.head();
    p.run(&["check"], None).expect_success("see approvals");
    p.fixture.git(&["rm", "-q", ".safix/declarations"]);
    p.fixture.git(&["commit", "-qm", "remove approvals"]);
    fs::write(
        p.fixture.repo.join(".git/shallow"),
        format!("{}\n", p.fixture.head()),
    )
    .unwrap();
    let result = p.run(&["sign", "--declarations"], None);
    assert!(
        !result.succeeded() && result.stderr.contains(&known),
        "{}",
        result.stderr
    );
}

#[test]
fn a_first_record_requires_a_full_review_and_warns_about_incomplete_history() {
    let p = Project::with_entries("SITE = { default = 'https://one.example.org' }");
    p.fixture.git(&["rm", "-q", ".safix/declarations"]);
    p.fixture
        .git(&["commit", "-qm", "project with a roster only"]);
    fs::write(
        p.fixture.repo.join(".git/shallow"),
        format!("{}\n", p.fixture.head()),
    )
    .unwrap();
    p.approve(&["trust", "--forget"]);
    p.approve(&["trust"]);
    refuses(&p, &["check"], ".safix/declarations");
    refuses(&p, &["sign", "--declarations"], "one.example.org");
    assert!(!p.run(&["sign", "--adopt"], Some("yes\n")).succeeded());
    let result = p.approve(&["sign", "--declarations"]);
    assert!(
        result.stderr.contains("shallow")
            && result.stderr.contains("one.example.org")
            && result.stderr.contains("alice/api"),
        "{}",
        result.stderr
    );
    p.run(&["check"], None)
        .expect_refusal("a roster approval cannot establish the missing exposure history")
        .says(".safix/exposures.json");
    fs::remove_file(p.fixture.repo.join(".git/shallow")).unwrap();
    p.run(&["check"], None)
        .expect_success("check initial approvals");
}

#[test]
fn changing_reason_policy_requires_review_before_a_read() {
    let p = Project::new();
    edit(&p, |s| {
        s.replace("[project]", "[project]\nrequire_reason = true")
    });
    refuses(&p, &["get", "alice", "api_token"], "policy/requireReason");
}

#[test]
fn changed_mapping_stops_before_opening_the_store() {
    let p = Project::new();
    edit(&p, |s| s.replace("alice/api", "alice/demo"));
    let run = p.run(&["sync", "pass"], None);
    assert!(
        !run.succeeded()
            && run.stderr.contains("--declarations")
            && run.stderr.contains("old: sends")
            && run.stderr.contains("alice/api")
            && run.stderr.contains("new: sends")
            && run.stderr.contains("alice/demo"),
        "{}",
        run.stderr
    );
    assert_eq!(p.fixture.pass_recorded("argv"), Vec::<String>::new());
}

#[test]
fn onboarding_requires_review_of_the_hook_before_editing_the_roster() {
    let p = Project::new();
    edit(&p, |s| format!("onboarding_hook = 'true'\n{s}"));
    refuses(
        &p,
        &[
            "--accept-recipients",
            "adduser",
            "bob",
            &p.fixture.bob,
            "--yes",
        ],
        "onboarding",
    );
}

#[test]
fn enrollment_requires_review_of_the_hook_before_contacting_a_card() {
    let p = Project::new();
    edit(&p, |s| format!("enroll_hook = 'true'\n{s}"));
    let env = p.fixture.card_env();
    let mut args: Vec<_> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    args.extend([
        ("SAFIX_SIGNING_KEY", p.key.as_str()),
        ("SAFIX_NIX", "/absent/nix"),
    ]);
    let run = p.fixture.run_on_terminal(&["enroll", "alice"], "", &args);
    assert!(
        !run.succeeded()
            && run.stderr.contains("hook/enroll")
            && run.stderr.contains("--declarations"),
        "{}",
        run.stderr
    );
    assert_eq!(p.fixture.card_recorded("argv"), "");
}

#[test]
fn deleted_rules_and_older_records_are_not_an_approval() {
    let p = Project::with_entries("SITE = { default = 'https://one.example.org' }");
    let record = p.fixture.repo.join(".safix/declarations");
    let original = fs::read(&record).unwrap();
    edit(&p, |s| {
        s.replace("SITE = { default = 'https://one.example.org' }", "")
    });
    refuses(&p, &["check"], "delivery/default/site");
    p.approve_rules();
    p.run(&["check"], None).expect_success("approved removal");
    fs::write(&record, original).unwrap();
    let refused = p.run(&["get", "alice", "api_token"], None);
    assert!(
        !refused.succeeded() && refused.stderr.contains(".safix/declarations"),
        "{}",
        refused.stderr
    );
}

#[test]
fn review_is_scoped_to_the_running_command() {
    let p = Project::with_entries("SITE = { default = 'one' }\nOTHER = { default = 'one' }");
    edit(&p, |s| s.replace("default = 'one'", "default = 'two'"));
    let one = ["run", "--only", "site", "alice", "--", "true"];
    p.approve(&one);
    p.run(&one, None).expect_success("one reviewed rule");
    refuses(&p, &["check"], "delivery/default/other");
}

#[test]
fn a_plain_entry_and_description_do_not_change_the_rules() {
    let p = Project::new();
    edit(&p, |s| {
        s.replace("description = \"token\"", "description = \"new note\"")
            .replace("[pass]", "PLAIN = { held_by = 'alice' }\n[pass]")
    });
    p.run(
        &["env", "--only", "api_token", "--format", "json", "alice"],
        None,
    )
    .expect_success("plain entry");
    p.run(&["set", "alice", "plain"], Some("first"))
        .expect_success("store a new value without a review");
    let result = p.run(&["sign", "--declarations"], None);
    assert!(
        result.stderr.contains("already matches"),
        "{}",
        result.stderr
    );
}

#[test]
fn one_question_covers_a_new_generator_and_its_readers() {
    let p = Project::new();
    edit(&p, |s| {
        format!("{s}\n[users.bob]\nrecipient = '{}'\n", p.fixture.bob)
    });
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("trust bob");
    edit(&p, |s| {
        s.replace("[pass]", "EXTRA = { type = 'password', generate = true, held_by = 'alice', shared_with = ['bob'] }\n[pass]")
    });
    let args = ["generate", "alice", "extra"];
    refuses(
        &p,
        &["--accept-recipients", "generate", "alice", "extra"],
        "generator",
    );
    let result = p.approve(&args);
    assert!(
        result.stderr.contains("generator/alice/extra") && result.stderr.contains("bob"),
        "{}",
        result.stderr
    );
    p.run(&args, None).expect_success("already approved");
}

#[test]
fn a_new_default_and_a_new_destination_each_require_one_review_when_used() {
    let p = Project::new();
    edit(&p, |s| {
        s.replace(
            "[pass]",
            "SITE = { default = 'https://one.example.org' }\n[pass]",
        )
    });
    let result = p.approve(&["run", "--only", "site", "alice", "--", "true"]);
    assert!(result.stderr.contains("one.example.org"));
    edit(&p, |s| {
        format!(
            "{s}\n[pass.mappings.extra]\nmode = 'safix-to-pass'\nsafix = {{ user = 'alice', name = 'api_token' }}\npass = {{ path = 'alice/extra' }}\n"
        )
    });
    let result = p.approve(&["sync", "pass", "extra"]);
    assert!(result.stderr.contains("alice/extra"));
    p.run(&["check"], None).expect_success("reviewed rules");
}

#[test]
fn independent_rule_changes_merge_without_another_approval() {
    let p = Project::with_entries("SITE = { default = 'one' }");
    let f = &p.fixture;
    let branch = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "incoming"]);
    edit(&p, |s| s.replace("alice/api", "alice/demo"));
    p.approve_rules();
    f.git(&["switch", "-q", branch.trim()]);
    edit(&p, |s| s.replace("default = 'one'", "default = 'two'"));
    p.approve_rules();
    super::merge_incoming(&p);
    p.run(&["merge"], None)
        .expect_success("combine distinct approvals");
    f.git(&["commit", "-qm", "merge rules"]);
    p.run(&["check"], None)
        .expect_success("both approvals retained");
}

#[test]
fn conflicting_rules_require_review_of_the_staged_resolution() {
    let p = Project::with_entries("SITE = { default = 'one' }");
    let f = &p.fixture;
    let branch = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "incoming"]);
    edit(&p, |s| s.replace("default = 'one'", "default = 'two'"));
    p.approve_rules();
    f.git(&["switch", "-q", branch.trim()]);
    edit(&p, |s| s.replace("default = 'one'", "default = 'three'"));
    p.approve_rules();
    let path = f.repo.join("safix.toml");
    let ours = fs::read(&path).unwrap();
    super::merge_incoming(&p);
    fs::write(path, ours).unwrap();
    f.git(&["add", "safix.toml"]);
    let rejected = p.run(&["merge"], Some("yes\n"));
    assert!(
        !rejected.succeeded() && rejected.stderr.contains("delivery/default/site"),
        "{}",
        rejected.stderr
    );
    p.approve(&["merge"]);
    f.git(&["commit", "-qm", "resolve rules"]);
    p.run(&["check"], None).expect_success("reviewed merge");
}
