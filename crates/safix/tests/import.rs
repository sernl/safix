//! `safix import`: which keys land under which entries, what is never
//! replaced, and when the source is removed.
//!
//! Every repository here declares in `safix.toml`, so no nix is run. Sources
//! live beside the repository rather than in it, except where git's view of
//! the source is the subject.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring alice and the given `[profiles.default]` lines; the
/// policy is written and everything is committed.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "# The demo project's secrets.\n\
             [project]\n\
             name = \"demo\"\n\
             revision = \"1.0\"\n\
             \n\
             [users.alice]\n\
             recipient = \"{}\"\n\
             \n\
             [profiles.default]\n\
             {entries}\n",
            fixture.alice
        ),
    )
    .unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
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

/// A run whose refusal carries its code.
fn refused(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_graphical_env(arguments, &[NO_NIX])
}

/// A source file beside the repository.
fn source(fixture: &Fixture, text: &str) -> PathBuf {
    let path = fixture.work.join("source.env");
    std::fs::write(&path, text).unwrap();
    path
}

fn commits(fixture: &Fixture) -> usize {
    fixture
        .git(&["rev-list", "--count", "HEAD"])
        .trim()
        .parse()
        .unwrap()
}

fn value(fixture: &Fixture, entry: &str) -> String {
    String::from_utf8(
        run(fixture, &["get", "alice", entry], None)
            .expect_success("get")
            .stdout,
    )
    .unwrap()
}

/// Every file of the working tree outside `.git`, as text where it is text.
fn tree_text(root: &Path) -> String {
    let mut text = String::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|name| name == ".git") {
                continue;
            }
            if path.is_dir() {
                pending.push(path);
            } else {
                text.push_str(&String::from_utf8_lossy(&std::fs::read(&path).unwrap()));
            }
        }
    }
    text
}

/// A git that runs the real one, then `after` as a shell fragment once a
/// `commit` invocation has succeeded, with `$count` the number of commits
/// this wrapper has seen so far.
fn git_wrapper(fixture: &Fixture, after: &str) -> String {
    let wrapper = fixture.work.join("git-wrapper");
    let counter = fixture.work.join("git-wrapper-count");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n\
             {real} \"$@\" || exit $?\n\
             case \" $* \" in *\" commit \"*) ;; *) exit 0 ;; esac\n\
             count=$(( $(cat {counter} 2>/dev/null || echo 0) + 1 ))\n\
             echo $count > {counter}\n\
             {after}\n\
             exit 0\n",
            real = harness::real_git(),
            counter = counter.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &wrapper,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    wrapper.display().to_string()
}

#[test]
fn an_undeclared_key_stops_the_run_unwritten() {
    let fixture = declared("API_KEY = {}");
    let path = source(
        &fixture,
        "API_KEY=key-canary-1\nSTRIPE_KEY=stripe-canary-2\n",
    );
    let before = commits(&fixture);

    let refusal = refused(&fixture, &["import", path.to_str().unwrap()]);
    assert_eq!(refusal.refusal_code(), "import_undeclared");
    refusal.says("STRIPE_KEY (line 2)");
    refusal.silent_about("canary");

    assert_eq!(commits(&fixture), before);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn a_dotenv_import_lands_each_value_under_its_entry() {
    let fixture = declared("API_KEY = {}\nDB_URL = {}\nCERT = {}");
    let path = source(
        &fixture,
        "# exported by hand\n\
         export API_KEY=key-canary-1\n\
         DB_URL=\"postgres://u:p@h/db-canary-2\"\n\
         CERT='line-canary-3\n\
         second line'\n",
    );
    let before = commits(&fixture);

    let imported =
        run(&fixture, &["import", path.to_str().unwrap()], None).expect_success("import");
    imported.says("3 imported");

    assert_eq!(value(&fixture, "api_key"), "key-canary-1");
    assert_eq!(value(&fixture, "db_url"), "postgres://u:p@h/db-canary-2");
    assert_eq!(value(&fixture, "cert"), "line-canary-3\nsecond line");
    assert_eq!(commits(&fixture), before + 3);

    let messages = fixture.git(&["log", "--all", "--format=%B"]);
    let everything = format!(
        "{}{messages}{}",
        imported.combined(),
        tree_text(&fixture.repo)
    );
    assert!(
        !everything.contains("canary"),
        "a value escaped into the output, a commit message or the tree"
    );
}

#[test]
fn a_held_value_is_never_replaced() {
    let fixture = declared("API_KEY = {}");
    run(&fixture, &["set", "alice", "api_key"], Some("held-value")).expect_success("set");
    let file = fixture.repo.join("secrets/safix/users/alice/secrets.yaml");
    let held = std::fs::read(&file);
    let path = source(&fixture, "API_KEY=other-canary\n");

    run(&fixture, &["import", path.to_str().unwrap()], None)
        .expect_success("import")
        .says("held with a different value, left alone");

    assert_eq!(value(&fixture, "api_key"), "held-value");
    assert_eq!(std::fs::read(&file).ok(), held.ok());
}

#[test]
fn an_interrupted_import_resumes() {
    let fixture = declared("ONE = {}\nTWO = {}\nTHREE = {}");
    let path = source(&fixture, "ONE=canary-1\nTWO=canary-2\nTHREE=canary-3\n");
    let before = commits(&fixture);
    let wrapper = git_wrapper(&fixture, "");
    let failing = fixture.work.join("git-failing");
    std::fs::write(
        &failing,
        format!(
            "#!/bin/sh\n\
             case \" $* \" in *\" commit \"*)\n\
             n=$(( $(cat {counter} 2>/dev/null || echo 0) + 1 ))\n\
             [ $n -eq 3 ] && {{ echo $n > {counter}; echo refused >&2; exit 1; }} ;;\n\
             esac\n\
             exec {wrapper} \"$@\"\n",
            counter = fixture.work.join("git-wrapper-count").display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &failing,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();

    let interrupted = fixture.run_env(
        &["import", path.to_str().unwrap()],
        None,
        &[NO_NIX, ("SAFIX_GIT", failing.to_str().unwrap())],
    );
    assert!(!interrupted.succeeded(), "the third commit was refused");
    assert_eq!(commits(&fixture), before + 2);

    fixture.git(&["reset", "-q", "--hard"]);
    run(&fixture, &["import", path.to_str().unwrap()], None)
        .expect_success("the rerun")
        .says("1 imported, 2 already held");
    assert_eq!(commits(&fixture), before + 3);
    for (entry, expected) in [
        ("one", "canary-1"),
        ("two", "canary-2"),
        ("three", "canary-3"),
    ] {
        assert_eq!(value(&fixture, entry), expected);
    }
}

#[test]
fn the_source_is_deleted_only_when_every_key_is_verified() {
    let fixture = declared("API_KEY = {}\nDB_URL = {}");
    let path = source(&fixture, "API_KEY=canary-1\nDB_URL=canary-2\n");

    run(
        &fixture,
        &["import", path.to_str().unwrap(), "--delete-source", "--yes"],
        None,
    )
    .expect_success("import and delete")
    .says("unlinked, not overwritten");

    assert!(!path.exists());
    assert_eq!(value(&fixture, "db_url"), "canary-2");
}

#[test]
fn one_unaccounted_key_keeps_the_source() {
    let fixture = declared("API_KEY = {}\nDB_URL = {}");
    let path = source(&fixture, "API_KEY=canary-1\nDB_URL=canary-2\n");

    let refusal = refused(
        &fixture,
        &[
            "import",
            path.to_str().unwrap(),
            "--only",
            "API_KEY",
            "--delete-source",
            "--yes",
        ],
    );
    assert_eq!(refusal.refusal_code(), "import_delete_unaccounted");
    assert!(path.exists());
    assert_eq!(value(&fixture, "api_key"), "canary-1");

    // A key whose entry already holds other bytes is not in custody with the
    // bytes the source holds, so the source is all that has them.
    let fixture = declared("API_KEY = {}");
    run(&fixture, &["set", "alice", "api_key"], Some("held-value")).expect_success("set");
    let path = source(&fixture, "API_KEY=canary-1\n");
    let refusal = refused(
        &fixture,
        &["import", path.to_str().unwrap(), "--delete-source", "--yes"],
    );
    assert_eq!(refusal.refusal_code(), "import_delete_unaccounted");
    assert!(path.exists());
    assert_eq!(value(&fixture, "api_key"), "held-value");
}

#[test]
fn a_changed_source_is_kept() {
    let fixture = declared("API_KEY = {}");
    let path = source(&fixture, "API_KEY=canary-1\n");
    let wrapper = git_wrapper(
        &fixture,
        &format!("echo '# appended' >> {}", path.display()),
    );

    let refusal = fixture.run_graphical_env(
        &["import", path.to_str().unwrap(), "--delete-source", "--yes"],
        &[NO_NIX, ("SAFIX_GIT", wrapper.as_str())],
    );
    assert_eq!(refusal.refusal_code(), "import_source_changed");
    assert!(path.exists());
}

#[test]
fn no_confirmation_keeps_the_source() {
    let fixture = declared("API_KEY = {}");
    let path = source(&fixture, "API_KEY=canary-1\n");

    let refusal = refused(
        &fixture,
        &["import", path.to_str().unwrap(), "--delete-source"],
    );
    assert_eq!(refusal.refusal_code(), "import_delete_unconfirmed");
    assert!(path.exists());
}

#[test]
fn a_committed_source_is_disclosed() {
    let fixture = declared("API_KEY = {}");
    let path = fixture.repo.join(".env");
    std::fs::write(&path, "API_KEY=canary-1\n").unwrap();
    commit(&fixture, "the mistake");

    run(&fixture, &["import", ".env"], None)
        .expect_success("import")
        .says("1 commit(s)")
        .says("safix set alice api_key");
}

#[test]
fn a_verification_mismatch_keeps_the_source() {
    let fixture = declared("API_KEY = {}");
    let file = "secrets/safix/users/alice/secrets.yaml";
    run(&fixture, &["set", "alice", "api_key"], Some("decoy-value")).expect_success("set");
    let decoy = fixture.work.join("decoy.yaml");
    std::fs::copy(fixture.repo.join(file), &decoy).unwrap();
    fixture.git(&["reset", "-q", "--hard", "HEAD~1"]);

    let path = source(&fixture, "API_KEY=canary-1\n");
    let wrapper = git_wrapper(
        &fixture,
        &format!(
            "[ $count -eq 1 ] && cp {decoy} {target} && {real} -C {repo} commit -q -am rewritten",
            decoy = decoy.display(),
            target = fixture.repo.join(file).display(),
            real = harness::real_git(),
            repo = fixture.repo.display(),
        ),
    );

    let refusal = fixture.run_graphical_env(
        &["import", path.to_str().unwrap(), "--delete-source", "--yes"],
        &[NO_NIX, ("SAFIX_GIT", wrapper.as_str())],
    );
    assert_eq!(refusal.refusal_code(), "import_verification_failed");
    assert!(path.exists());
}

#[test]
fn declare_preserves_the_file_and_precedes_the_values() {
    let fixture = declared("API_KEY = {}");
    let before = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    let path = source(&fixture, "API_KEY=canary-1\nNEW_KEY=canary-2\n");

    run(
        &fixture,
        &["import", path.to_str().unwrap(), "--declare"],
        None,
    )
    .expect_success("import --declare");

    let after = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    let inserted = after
        .strip_prefix(before.as_str())
        .expect("the file before the run is a prefix of the file after it");
    assert_eq!(inserted.lines().count(), 1, "inserted: {inserted:?}");
    assert!(inserted.starts_with("NEW_KEY = "), "inserted: {inserted:?}");

    let subjects = fixture.git(&["log", "--format=%s", "-3", "--reverse"]);
    let subjects: Vec<&str> = subjects.lines().collect();
    assert!(
        subjects[0].starts_with("feat(safix): declare NEW_KEY"),
        "{subjects:?}"
    );
    assert!(subjects[1].contains("import api_key"), "{subjects:?}");
    assert!(subjects[2].contains("import new_key"), "{subjects:?}");
    assert_eq!(value(&fixture, "new_key"), "canary-2");
}

/// A key a public output is delivered under is refused with the file and the
/// command that mints it, and nothing beside it is imported.
#[test]
fn a_key_of_a_public_output_is_refused() {
    let fixture = declared(
        "API = {}\n\
         SSH_KEY = { type = \"ssh_private_key\", generate = { files = { SSH_PUBLIC = { output = \"public\", secret = false } } } }\n\
         SSH_PUBLIC = {}",
    );
    let before = commits(&fixture);
    let path = source(&fixture, "API=one\nSSH_PUBLIC=two\n");
    let refusal = refused(&fixture, &["import", path.to_str().unwrap()]);
    assert_eq!(refusal.refusal_code(), "public_not_editable");
    // The plain report, whose lines are not wrapped at the width of a terminal.
    let refusal = run(&fixture, &["import", path.to_str().unwrap()], None);
    refusal.says("public/safix/users/alice/ssh_public/value");
    refusal.says("safix generate alice ssh_key");
    assert_eq!(commits(&fixture), before);
}
