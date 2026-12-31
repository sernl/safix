use super::{Project, fs};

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
    let p = Project::with_entries(
        "EXTRA = { type = 'password', generate = true, held_by = 'alice' }",
    );
    edit(&p, |s| s.replace("generate = true", "generate = { length = 32 }"));
    refuses(&p, &["generate", "alice", "extra"], "generator");
}

#[test]
fn changed_mapping_stops_before_opening_the_store() {
    let p = Project::new();
    edit(&p, |s| s.replace("alice/api", "alice/demo"));
    refuses(&p, &["sync", "pass"], "alice/demo");
    assert!(p.fixture.pass_recorded("argv").is_empty());
}

#[test]
fn onboarding_requires_review_of_the_hook_before_editing_the_roster() {
    let p = Project::new();
    edit(&p, |s| format!("onboarding_hook = 'true'\n{s}"));
    refuses(
        &p,
        &["--accept-recipients", "adduser", "bob", &p.fixture.bob, "--yes"],
        "onboarding",
    );
}

#[test]
fn enrollment_requires_review_of_the_hook_before_contacting_a_card() {
    let p = Project::new();
    edit(&p, |s| format!("enroll_hook = 'true'\n{s}"));
    let env = p.fixture.card_env();
    let mut args: Vec<_> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    args.extend([("SAFIX_SIGNING_KEY", p.key.as_str()), ("SAFIX_NIX", "/absent/nix")]);
    let run = p.fixture.run_on_terminal(&["enroll", "alice"], "", &args);
    assert!(
        !run.succeeded() && run.stderr.contains("hook/enroll") && run.stderr.contains("--declarations"),
        "{}",
        run.stderr
    );
    assert!(p.fixture.card_recorded("argv").is_empty());
}
