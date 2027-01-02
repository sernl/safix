//! `safix sync sops-file` and `safix audit sops-file` against real SOPS files
//! safix does not govern.
//!
//! Everything here is real: the files are encrypted by the sops on the path to
//! two recipients, the fixture's alice and an owner minted for the test, and
//! what a run left is decrypted with the owner's identity alone. So a write that
//! dropped the owner fails on the decrypt rather than on a metadata comparison.
//!
//! Every expectation is asserted against a literal written in this file.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};

use harness::{ALICE_FILE, Fixture, real_sops, shim};
use serde_json::json;

const YAML: &str = "\
# who runs this: the billing team
billing:
  # rotated by hand
  token: old-token
  port: 5432
hosts:
  - one.example
  - two.example
other: untouched-value
";

/// A SOPS file outside the repository, and the identity of the person who owns
/// it.
struct Foreign {
    path: PathBuf,
    owner: PathBuf,
}

impl Foreign {
    fn new(fixture: &Fixture, name: &str, plain: &str, rules: &[&str]) -> Self {
        let (recipient, owner) = fixture.new_identity("owner");
        let directory = fixture.scratch_dir("another-project");
        let path = directory.join(name);
        std::fs::write(&path, plain).unwrap();
        // The other project's own layout, which a write has to keep.
        std::fs::write(
            directory.join(".sops.yaml"),
            "stores:\n  yaml:\n    indent: 2\n",
        )
        .unwrap();
        let encrypted = harness::confined("sops")
            .arg("encrypt")
            .arg("--age")
            .arg(format!("{},{recipient}", fixture.alice))
            .args(rules)
            .arg(&path)
            .current_dir(&directory)
            .output()
            .unwrap();
        assert!(
            encrypted.status.success(),
            "the fixture file was not encrypted: {}",
            String::from_utf8_lossy(&encrypted.stderr)
        );
        std::fs::write(&path, encrypted.stdout).unwrap();
        Self { path, owner }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap()
    }

    /// The plaintext, as the owner's identity alone decrypts it.
    fn plain(&self) -> String {
        let decrypted = harness::confined("sops")
            .arg("decrypt")
            .arg(&self.path)
            .current_dir(self.path.parent().unwrap())
            .env("SOPS_AGE_KEY_FILE", &self.owner)
            .output()
            .unwrap();
        assert!(
            decrypted.status.success(),
            "the owner can no longer decrypt the file: {}",
            String::from_utf8_lossy(&decrypted.stderr)
        );
        String::from_utf8(decrypted.stdout).unwrap()
    }

    /// The owner changes one value with their own sops.
    fn owner_sets(&self, index: &str, value: &str) {
        let set = harness::confined("sops")
            .arg("set")
            .arg(&self.path)
            .arg(index)
            .arg(format!("\"{value}\""))
            .env("SOPS_AGE_KEY_FILE", &self.owner)
            .status()
            .unwrap();
        assert!(set.success());
    }
}

/// The lines that differ between two texts of one length, by the key they set.
fn changed(before: &str, after: &str) -> Vec<String> {
    assert_eq!(
        before.lines().count(),
        after.lines().count(),
        "lines were added or removed:\n{after}"
    );
    before
        .lines()
        .zip(after.lines())
        .filter(|(before, after)| before != after)
        .map(|(_, after)| {
            after
                .split([':', '='])
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .collect()
}

fn mapping(fixture: &mut Fixture, mode: &str, file: &Path, key: &str) {
    fixture.seed_output("token", ALICE_FILE);
    fixture.seed_store_mapping(
        "sops-file",
        "billing",
        mode,
        ("alice", "token"),
        &json!({ "file": file, "key": key, "format": null }),
        &json!({}),
    );
}

fn holds(fixture: &Fixture, value: &str) {
    fixture
        .run_with(&["set", "alice", "token"], value)
        .expect_success("seeding the safix side");
}

fn nothing_left_beside(file: &Path) {
    let beside: Vec<String> = std::fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("safix-tmp"))
        .collect();
    assert!(beside.is_empty(), "a candidate was left behind: {beside:?}");
}

/// A push changes one line of ciphertext and nothing else: the comments, the
/// order, the layout, the permissions, the recipients and every other value's
/// ciphertext stay, and the value is in no argument vector or environment.
#[test]
fn a_push_changes_one_value_and_nothing_else() {
    let mut fixture = Fixture::new();
    let foreign = Foreign::new(&fixture, "secrets.yaml", YAML, &[]);
    mapping(
        &mut fixture,
        "safix-to-sops-file",
        &foreign.path,
        "billing/token",
    );
    holds(&fixture, "safix-token");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&foreign.path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    let before = foreign.text();

    fixture
        .run(&["audit", "sops-file"])
        .expect_refusal("an audit of two values that differ")
        .says("diverged");
    assert_eq!(foreign.text(), before, "an audit wrote");

    let spool = fixture.work.join("sops-spy");
    let sops = real_sops();
    let run = fixture
        .run_env(
            &["sync", "sops-file"],
            None,
            &[
                ("SAFIX_SOPS", shim()),
                ("SAFIX_SHIM_ROLE", "spy"),
                ("SAFIX_SHIM_SOPS", &sops),
                ("SAFIX_SHIM_SPY", spool.to_str().unwrap()),
            ],
        )
        .expect_success("a push");
    run.says("safix-to-sops-file  updated");
    run.silent_about("safix-token");

    let after = foreign.text();
    // sops stamps `lastmodified` in whole seconds, so it moves only where the
    // push falls in a later second than the write before it.
    let mut lines = changed(&before, &after);
    lines.retain(|key| key != "lastmodified");
    assert_eq!(lines, ["token", "mac"]);
    assert_eq!(foreign.plain(), YAML.replace("old-token", "safix-token"));
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&foreign.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "the file's permissions changed");
    }
    nothing_left_beside(&foreign.path);

    let argv = std::fs::read_to_string(spool.join("argv")).unwrap();
    assert!(argv.contains("--value-stdin"), "no write was observed");
    assert!(!argv.contains("safix-token"), "the value travelled argv");
    assert!(
        !std::fs::read_to_string(spool.join("environ"))
            .unwrap()
            .contains("safix-token"),
        "the value travelled the environment"
    );

    fixture
        .run(&["sync", "sops-file"])
        .expect_success("a second run")
        .says("unchanged");
    assert_eq!(foreign.text(), after, "an unchanged run wrote");
}

/// A key that is not there is added, encrypted, in each format sops keeps keys
/// in, and what was there keeps its ciphertext.
#[test]
fn a_push_adds_an_absent_key_in_every_keyed_format() {
    for (name, plain, key, expected) in [
        (
            "s.json",
            "{\n\t\"other\": \"untouched\"\n}",
            "fresh/token",
            "{\n\t\"other\": \"untouched\",\n\t\"fresh\": {\n\t\t\"token\": \"safix-token\"\n\t}\n}",
        ),
        (
            "s.env",
            "# note\nOTHER=untouched\n",
            "TOKEN",
            "# note\nOTHER=untouched\nTOKEN=safix-token\n",
        ),
        (
            "s.ini",
            "; note\n[app]\nother = untouched\n",
            "app/token",
            "; note\n[app]\nother = untouched\ntoken = safix-token\n",
        ),
    ] {
        let mut fixture = Fixture::new();
        let foreign = Foreign::new(&fixture, name, plain, &[]);
        mapping(&mut fixture, "backup", &foreign.path, key);
        holds(&fixture, "safix-token");
        let other = |text: &str| {
            text.lines()
                .find(|line| line.to_lowercase().contains("other"))
                .map(|line| {
                    line.chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                        .trim_end_matches(',')
                        .to_owned()
                })
                .unwrap()
        };
        let before = foreign.text();

        fixture
            .run(&["sync", "sops-file"])
            .expect_success(name)
            .says("backup  updated");
        assert_eq!(
            other(&before),
            other(&foreign.text()),
            "{name}: another value was encrypted again"
        );
        let squeezed = |text: &str| {
            text.lines()
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
        };
        assert_eq!(squeezed(&foreign.plain()), squeezed(expected), "{name}");
    }
}

/// A pull takes the value into safix and leaves the file alone.
#[test]
fn a_pull_leaves_the_file_alone() {
    let mut fixture = Fixture::new();
    let foreign = Foreign::new(&fixture, "secrets.yaml", YAML, &[]);
    mapping(&mut fixture, "sops-file-to-safix", &foreign.path, "hosts/1");
    let before = foreign.text();
    fixture
        .run(&["sync", "sops-file"])
        .expect_success("a pull of a list item")
        .says("pulled");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "two.example");
    assert_eq!(foreign.text(), before, "a pull wrote the file");
}

/// A two-way mapping keeps its agreement encrypted in the file, and the next run
/// follows the side that moved.
#[test]
fn a_two_way_mapping_keeps_its_record_encrypted_in_the_file() {
    let mut fixture = Fixture::new();
    let foreign = Foreign::new(&fixture, "secrets.yaml", YAML, &[]);
    mapping(&mut fixture, "two-way", &foreign.path, "billing/fresh");
    holds(&fixture, "safix-token");
    fixture
        .run(&["sync", "sops-file"])
        .expect_success("the first two-way run")
        .says("updated");
    let text = foreign.text();
    assert!(text.contains("safix-sync-state:"), "no record was kept");
    assert!(
        !text.contains("safix-sync-v"),
        "the record is readable without decrypting:\n{text}"
    );
    assert!(
        foreign
            .plain()
            .contains("safix-sync-state:\n  billing/fresh: safix-sync-v2 "),
        "{}",
        foreign.plain()
    );

    foreign.owner_sets("[\"billing\"][\"fresh\"]", "owner-token");
    fixture
        .run(&["sync", "sops-file"])
        .expect_success("a run after the owner's change")
        .says("pulled");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "owner-token");

    foreign.owner_sets("[\"billing\"][\"fresh\"]", "owner-again");
    holds(&fixture, "safix-again");
    let before = foreign.text();
    fixture
        .run(&["sync", "sops-file"])
        .expect_refusal("a run after both sides changed")
        .says("conflict");
    assert_eq!(foreign.text(), before, "a conflict wrote");
}

/// Where the file's own rules would leave the value readable, or a two-way
/// record readable, nothing is written; a key those rules encrypt is.
#[test]
fn a_key_the_files_rules_leave_readable_is_refused() {
    let plain = "kind: Secret\nstringData:\n  token: old\n";
    let rules = ["--encrypted-regex", "^stringData$"];
    for (mode, key) in [
        ("safix-to-sops-file", "metadata/token"),
        ("safix-to-sops-file", "kind"),
        ("two-way", "stringData/fresh"),
    ] {
        let mut fixture = Fixture::new();
        let foreign = Foreign::new(&fixture, "manifest.yaml", plain, &rules);
        mapping(&mut fixture, mode, &foreign.path, key);
        holds(&fixture, "safix-token");
        let before = foreign.text();
        let run = fixture
            .run(&["sync", "sops-file"])
            .expect_refusal("a write the file would keep readable");
        run.says("rules leave");
        run.silent_about("safix-token");
        assert_eq!(foreign.text(), before, "{key} was written");
        nothing_left_beside(&foreign.path);
    }

    let mut fixture = Fixture::new();
    let foreign = Foreign::new(&fixture, "manifest.yaml", plain, &rules);
    mapping(
        &mut fixture,
        "safix-to-sops-file",
        &foreign.path,
        "stringData/fresh",
    );
    holds(&fixture, "safix-token");
    fixture
        .run(&["sync", "sops-file"])
        .expect_success("a key the rules encrypt");
    assert_eq!(
        foreign.plain(),
        "kind: Secret\nstringData:\n  token: old\n  fresh: safix-token\n"
    );
}

/// A file safix governs is not a target, however it is spelled.
#[test]
fn a_file_safix_governs_is_refused_as_a_target() {
    for spelled in ["relative", "absolute", "through a link"] {
        let mut fixture = Fixture::new();
        fixture.seed_output("other", ALICE_FILE);
        fixture
            .run_with(&["set", "alice", "other"], "safix-other")
            .expect_success("seeding a governed file");
        let governed = fixture.repo.join(ALICE_FILE);
        let named = match spelled {
            "relative" => PathBuf::from(ALICE_FILE),
            "absolute" => governed.clone(),
            _ => {
                let link = fixture.scratch("link.yaml");
                std::os::unix::fs::symlink(&governed, &link).unwrap();
                link
            }
        };
        mapping(&mut fixture, "sops-file-to-safix", &named, "other");
        let before = std::fs::read(&governed).unwrap();
        fixture
            .run(&["sync", "sops-file"])
            .expect_refusal(spelled)
            .says("safix governs this file itself");
        assert_eq!(std::fs::read(&governed).unwrap(), before);
    }
}

/// A file that is absent, that no identity here opens, or whose key path ends
/// at several values is refused naming what the operator does.
#[test]
fn an_unusable_file_is_refused_naming_what_the_operator_does() {
    let mut fixture = Fixture::new();
    let absent = fixture.scratch("absent.yaml");
    mapping(&mut fixture, "safix-to-sops-file", &absent, "token");
    holds(&fixture, "safix-token");
    fixture
        .run(&["sync", "sops-file"])
        .expect_refusal("a push into an absent file")
        .says("there is no file at")
        .says("Create it with sops");
    assert!(!absent.exists(), "safix created the file");

    let mut fixture = Fixture::new();
    let foreign = Foreign::new(&fixture, "secrets.yaml", YAML, &[]);
    mapping(&mut fixture, "safix-to-sops-file", &foreign.path, "billing");
    holds(&fixture, "safix-token");
    let before = foreign.text();
    fixture
        .run(&["sync", "sops-file"])
        .expect_refusal("a key path naming a map")
        .says("does not end at one value");
    assert_eq!(foreign.text(), before);

    let (stranger, _) = fixture.new_identity("stranger");
    let alone = harness::confined("sops")
        .args(["--config", "/dev/null", "encrypt", "--age", &stranger])
        .args([
            "--input-type",
            "yaml",
            "--output-type",
            "yaml",
            "/dev/stdin",
        ])
        .stdin(std::fs::File::open(plain_file(&fixture)).unwrap())
        .output()
        .unwrap();
    assert!(alone.status.success());
    std::fs::write(&foreign.path, &alone.stdout).unwrap();
    fixture
        .run(&["sync", "sops-file"])
        .expect_refusal("a file this identity does not open")
        .says("sops did not decrypt it")
        .says("ask the file's owner to add one");
    assert_eq!(std::fs::read(&foreign.path).unwrap(), alone.stdout);
}

fn plain_file(fixture: &Fixture) -> PathBuf {
    let path = fixture.scratch("plain.yaml");
    std::fs::write(&path, YAML).unwrap();
    path
}

#[path = "support/store_cases.rs"]
mod cases;

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    cases::modes("sops-file", |mode| {
        let mut f = Fixture::new();
        let file = Foreign::new(&f, "team.yaml", "other: unrelated\n", &[]);
        mapping(&mut f, mode, &file.path, "token");
        cases::Cases {
            fixture: &f,
            target: "sops-file",
            env: &[],
            feed: "",
            other: &|text| {
                if !file.path.exists() {
                    std::fs::rename(file.path.with_file_name("renamed.yaml"), &file.path).unwrap();
                }
                let mut cmd = harness::confined("sops");
                cmd.args(["set", "--value-stdin"])
                    .arg(&file.path)
                    .arg(r#"["token"]"#)
                    .env("SOPS_AGE_KEY_FILE", &file.owner);
                assert!(
                    cases::pipe(&mut cmd, &serde_json::to_vec(text).unwrap())
                        .status
                        .success()
                );
            },
        }
        .at_address(mode, |moved| Fixture::relocate(&file.path, moved), None);
    });
}
