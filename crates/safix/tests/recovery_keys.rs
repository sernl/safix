//! Recovery keys: an entry encrypted to one more declared key, which opens
//! that entry's file and no other.
//!
//! Every fixture is a real `safix.toml` resolved without nix and real files
//! written by real sops and age, and what a key can open is established by
//! decrypting with that key's identity alone.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use harness::{ALICE_FILE, Fixture, Run, safix};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

const OFFSITE_FILE: &str = "secrets/safix/shared/alice,offsite/secrets.yaml";
const CHANGED: &str = "safix::check::recovery_audience_changed";

/// alice and bob declared, and `offsite` with the identity its recipient was
/// made with.
struct Tree {
    fixture: Fixture,
    offsite: String,
    identity: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let fixture = Fixture::new();
        let (offsite, identity) = fixture.new_identity("offsite");
        Self {
            fixture,
            offsite,
            identity,
        }
    }

    /// Declare `profiles` beside the people and `offsite`, and commit.
    fn declare(&self, profiles: &str) {
        let key = format!(
            "[recovery_keys.offsite]\nrecipient = \"{}\"\nnote = \"in the safe deposit box\"\n\n",
            self.offsite
        );
        self.declare_with(&key, profiles);
    }

    fn declare_with(&self, keys: &str, profiles: &str) {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{}\"\n\n\
             [users.bob]\nrecipient = \"{}\"\n\n{keys}{profiles}",
            self.fixture.alice, self.fixture.bob
        );
        std::fs::write(self.fixture.repo.join("safix.toml"), text).unwrap();
        self.commit("declare");
    }

    fn commit(&self, message: &str) {
        self.fixture.git(&["add", "-A"]);
        self.fixture
            .git(&["commit", "-q", "--allow-empty", "-m", message]);
    }

    fn run(&self, arguments: &[&str]) -> Run {
        self.fixture.run_env(arguments, None, &[NO_NIX])
    }

    /// `audit` reaches for a password store, which the harness stubs.
    fn audit(&self, arguments: &[&str]) -> Run {
        let store = self.fixture.store_env();
        let mut extra: Vec<(&str, &str)> = store
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        extra.push(NO_NIX);
        self.fixture.run_env(arguments, None, &extra)
    }

    fn fix(&self) -> Run {
        self.run(&["fix", "--yes"])
            .expect_success("fix converges the tree")
    }

    fn set(&self, user: &str, name: &str, value: &str) {
        self.fixture
            .run_env(&["set", user, name], Some(value), &[NO_NIX])
            .expect_success("setting a value");
    }

    /// `get` with one identity offered and no other.
    fn get_with(&self, identity: &Path, user: &str, name: &str) -> Run {
        self.fixture.run_env(
            &["get", user, name],
            None,
            &[
                NO_NIX,
                ("SOPS_AGE_KEY_FILE", identity.to_str().unwrap()),
                ("SAFIX_IDENTITY_ORDER", "file"),
            ],
        )
    }

    /// A command as a report prints it, run by a shell in the repository with
    /// `safix` being the one under test.
    fn follow(&self, command: &str) -> Run {
        let script = format!("safix() {{ '{}' \"$@\"; }}\n{command}", safix());
        self.fixture
            .run_program("sh", &["-c", &script], None, &[NO_NIX])
    }
}

/// Every finding of one code in a `check --json` report.
fn findings(run: &Run, code: &str) -> Vec<Value> {
    run.json()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == code)
        .cloned()
        .collect()
}

/// The remedy lines of a finding that run `program`.
fn commands(finding: &Value, program: &str) -> Vec<String> {
    finding["remedies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap().to_owned())
        .filter(|line| line.starts_with(program))
        .collect()
}

const TWO: &str = "[profiles.default]\n\
    PRODUCTION_DB = { held_by = \"alice\", recoverable_by = [\"offsite\"] }\n\
    API_TOKEN = { held_by = \"alice\" }\n";

/// Two entries with the same holder land in two files, and the key's identity
/// alone opens the one that names it and fails on the other.
#[test]
fn a_recovery_key_opens_the_entry_that_names_it_and_nothing_else() {
    let tree = Tree::new();
    tree.declare(TWO);
    let fixed = tree.fix();
    fixed.says("offsite (in the safe deposit box):");
    fixed.says("- alice production_db");
    tree.commit("policy");
    tree.set("alice", "production_db", "CANARY-db");
    tree.set("alice", "api_token", "CANARY-token");
    assert!(tree.fixture.repo.join(OFFSITE_FILE).exists());
    assert!(tree.fixture.repo.join(ALICE_FILE).exists());

    let recovered = tree
        .get_with(&tree.identity, "alice", "production_db")
        .expect_success("the recovery key alone opens its entry");
    assert_eq!(recovered.stdout, b"CANARY-db");
    let refused = tree
        .get_with(&tree.identity, "alice", "api_token")
        .expect_refusal("the recovery key opened an entry that does not name it");
    refused.silent_about("CANARY-token");

    let policy = std::fs::read_to_string(tree.fixture.repo.join(".sops.yaml")).unwrap();
    assert!(policy.contains("&offsite-recovery "), "{policy}");
    assert!(policy.contains("# in the safe deposit box"), "{policy}");
    assert_eq!(policy.matches("path_regex: ").count(), 2, "{policy}");
}

/// Every report names the key against the entries it opens, and a clean tree
/// stays clean.
#[test]
fn the_reports_name_the_key_and_every_entry_it_opens() {
    let tree = Tree::new();
    tree.declare(TWO);
    tree.fix();
    tree.set("alice", "production_db", "CANARY-db");
    tree.set("alice", "api_token", "CANARY-token");

    let check = tree.run(&["check"]).expect_success("a converged tree");
    check.says("Recovery keys. Whoever holds one can open every value listed under it.");
    check.says("offsite (in the safe deposit box):");
    check.says("- alice production_db");
    check.silent_about("- alice api_token");
    tree.run(&["check", "--explain"])
        .says("recoverable by offsite");

    let opens = json!([{ "user": "alice", "name": "production_db", "file": OFFSITE_FILE }]);
    let report = tree.run(&["check", "--json"]).json();
    assert_eq!(
        report["recoveryKeys"],
        json!([{ "name": "offsite", "note": "in the safe deposit box", "opens": opens }])
    );
    let entry = |document: &Value, name: &str| {
        document["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        entry(&report, "production_db")["recoverableBy"],
        json!(["offsite"])
    );
    assert!(entry(&report, "api_token").get("recoverableBy").is_none());

    let listed = tree.run(&["list", "alice", "--json"]).json();
    assert_eq!(
        entry(&listed, "production_db")["recoverableBy"],
        json!(["offsite"])
    );
    let table = tree.run(&["list", "alice"]);
    assert!(
        String::from_utf8_lossy(&table.stdout).contains("RECOVERABLE BY"),
        "{}",
        String::from_utf8_lossy(&table.stdout)
    );

    let audit = tree.audit(&["audit", "--json"]).json();
    assert_eq!(
        audit["recoveryKeys"],
        json!([{ "name": "offsite", "opens": opens }])
    );
    tree.audit(&["audit"]).says("- alice production_db");
}

/// A tree that declares no key prints and projects nothing about one.
#[test]
fn a_tree_without_recovery_keys_says_nothing_about_them() {
    let tree = Tree::new();
    tree.declare_with(
        "",
        "[profiles.default]\nAPI_TOKEN = { held_by = \"alice\" }\n",
    );
    tree.fix().silent_about("ecovery key");
    tree.set("alice", "api_token", "CANARY-token");
    tree.run(&["check"]).silent_about("ecovery key");
    let report = tree.run(&["check", "--json"]).json();
    assert!(report.get("recoveryKeys").is_none());
    let audit = tree.audit(&["audit", "--json"]).json();
    assert!(audit.get("recoveryKeys").is_none());
    let table = tree.run(&["list", "alice"]);
    assert!(!String::from_utf8_lossy(&table.stdout).contains("RECOVERABLE"));
    let policy = std::fs::read_to_string(tree.fixture.repo.join(".sops.yaml")).unwrap();
    assert!(!policy.contains("recovery_keys"), "{policy}");
}

/// Declared and named by nothing: a note, exit zero, and no rule or anchor.
#[test]
fn a_key_no_entry_names_is_a_note() {
    let tree = Tree::new();
    tree.declare("[profiles.default]\nAPI_TOKEN = { held_by = \"alice\" }\n");
    tree.fix();
    tree.set("alice", "api_token", "CANARY-token");
    let check = tree
        .run(&["check"])
        .expect_success("an unused key fails nothing");
    check.says("Recovery key offsite is declared and no entry names it");
    check.says("offsite (in the safe deposit box): opens nothing");
    let policy = std::fs::read_to_string(tree.fixture.repo.join(".sops.yaml")).unwrap();
    assert!(!policy.contains("offsite"), "{policy}");
}

/// The guide's route both ways. Naming a key moves the entry; `check` names the
/// old file, and the two commands it prints carry the value over and clear the
/// old file. Dropping the key moves it back, and `check` asks for a new value
/// instead of carrying the one the key can still read.
#[test]
fn a_value_follows_its_entry_to_a_recoverable_file_and_back_as_check_says() {
    let tree = Tree::new();
    let plain = TWO.replace(", recoverable_by = [\"offsite\"]", "");
    tree.declare(&plain);
    tree.fix();
    tree.set("alice", "production_db", "CANARY-carried value 'quoted'");
    tree.set("alice", "api_token", "CANARY-token");

    tree.declare(TWO);
    tree.fix();
    assert!(
        !tree.fixture.repo.join(OFFSITE_FILE).exists(),
        "fix moved a value between audiences"
    );
    let check = tree.run(&["check"]);
    assert_eq!(check.code, Some(1));
    check.says(&format!("now:    {OFFSITE_FILE}"));
    check.says(&format!(
        "before: {ALICE_FILE}, which still holds a value of it"
    ));
    check
        .says("This widens who can read it: offsite can open every value written to the new file.");
    let changed = findings(&tree.run(&["check", "--json"]), CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["fails"], false);
    assert_eq!(changed[0]["added"], json!(["offsite"]));
    assert_eq!(changed[0]["oldFileInUse"], true);

    let carry = commands(&changed[0], "sops decrypt");
    assert_eq!(carry.len(), 1, "{changed:#?}");
    assert!(carry[0].ends_with("| safix set alice production_db"));
    tree.follow(&carry[0])
        .expect_success("carrying the value over as check prints it");
    assert_eq!(tree.fixture.holds_anywhere("CANARY-carried"), None);
    let recovered = tree
        .get_with(&tree.identity, "alice", "production_db")
        .expect_success("the new file opens with the recovery key");
    assert_eq!(recovered.stdout, b"CANARY-carried value 'quoted'");

    let left = findings(&tree.run(&["check", "--json"]), CHANGED);
    assert_eq!(left[0]["written"], true, "the old copy is still reported");
    let clear = commands(&left[0], "sops unset");
    tree.follow(&clear[0])
        .expect_success("clearing the old file as check prints it");
    tree.commit("clear the old copy");
    tree.run(&["check"])
        .expect_success("the entry has moved and nothing is left behind");
    assert_eq!(
        tree.run(&["get", "alice", "api_token"]).stdout,
        b"CANARY-token",
        "the entry that did not move is untouched"
    );

    tree.declare(&plain);
    tree.fix();
    let check = tree.run(&["check"]);
    assert_eq!(check.code, Some(1));
    check.says(
        "offsite can no longer open new values, and still opens the old file in every commit",
    );
    check.says("so write a new value rather than carrying the old one over.");
    let back = findings(&tree.run(&["check", "--json"]), CHANGED);
    assert_eq!(back[0]["removed"], json!(["offsite"]));
    assert_eq!(back[0]["oldFileInUse"], false);
    assert!(commands(&back[0], "sops decrypt").is_empty());
    assert_eq!(
        commands(&back[0], "safix set"),
        ["safix set alice production_db"]
    );
    tree.set("alice", "production_db", "CANARY-rotated");
    let left = findings(&tree.run(&["check", "--json"]), CHANGED);
    tree.follow(&commands(&left[0], "git rm")[0])
        .expect_success("removing the old file as check prints it");
    tree.commit("remove the old file");
    tree.run(&["check"]).expect_success("back where it was");
    tree.get_with(&tree.identity, "alice", "production_db")
        .expect_refusal("a dropped recovery key opens the new value");
}

/// The key's recipient replaced in place: `check` says the new one cannot open
/// the file yet, and `fix` gives the file a new data key, so neither the old
/// identity nor the data key it once held opens it.
#[test]
fn a_replaced_recovery_recipient_is_shut_out_by_fix() {
    let mut tree = Tree::new();
    tree.declare(TWO);
    tree.fix();
    tree.set("alice", "production_db", "CANARY-db");
    tree.set("alice", "api_token", "CANARY-token");
    let old = tree.identity.clone();
    let ciphertext = |tree: &Tree| {
        std::fs::read_to_string(tree.fixture.repo.join(OFFSITE_FILE))
            .unwrap()
            .lines()
            .find(|line| line.starts_with("production_db:"))
            .unwrap()
            .to_owned()
    };
    let before = ciphertext(&tree);

    (tree.offsite, tree.identity) = tree.fixture.new_identity("offsite-again");
    tree.declare(TWO);
    let check = tree.run(&["check"]);
    assert_eq!(check.code, Some(1));
    check.says(&format!(
        "{OFFSITE_FILE} is to be opened by recovery key(s) that cannot open it yet: offsite."
    ));
    tree.fix();
    tree.commit("rewrapped");
    assert_ne!(
        ciphertext(&tree),
        before,
        "the file kept the data key the old recovery key held"
    );
    assert_eq!(
        tree.get_with(&tree.identity, "alice", "production_db")
            .expect_success("the new key opens the file")
            .stdout,
        b"CANARY-db"
    );
    tree.get_with(&old, "alice", "production_db")
        .expect_refusal("the replaced key still opens the file");
    tree.run(&["check"])
        .expect_success("the replacement converged");
}

/// Shared, granted, generated and raw age entries, a second profile and a key
/// each: the recovery key opens every one of them, and the people do too.
#[test]
fn every_kind_of_entry_can_be_recoverable() {
    let tree = Tree::new();
    tree.declare(
        "[profiles.default]\n\
         TEAM = { carried_by = [\"alice\", \"bob\"], shared = true, recoverable_by = [\"offsite\"] }\n\
         GRANTED = { held_by = \"alice\", shared_with = [\"bob\"], recoverable_by = [\"offsite\"] }\n\
         MINTED = { held_by = \"alice\", type = \"password\", generate = true, recoverable_by = [\"offsite\"] }\n\
         RAW = { held_by = \"alice\", format = \"age\", recoverable_by = [\"offsite\"] }\n\
         PLAIN = { held_by = \"alice\" }\n\n\
         [profiles.production]\n\
         PLAIN = { recoverable_by = [\"offsite\"] }\n\
         MINTED = { recoverable_by = [], generate = true, type = \"password\" }\n",
    );
    tree.fix();
    for name in [
        "team",
        "granted",
        "raw",
        "plain",
        "plain--production",
        "team--production",
        "granted--production",
        "raw--production",
    ] {
        tree.set("alice", name, &format!("CANARY-{name}"));
    }
    tree.run(&["generate"]).expect_success("minting");

    let alice = |name: &str| tree.run(&["get", "alice", name]).stdout;
    for name in [
        "team",
        "granted",
        "minted",
        "raw",
        "plain--production",
        "team--production",
    ] {
        let held = alice(name);
        assert!(!held.is_empty(), "alice cannot read {name}");
        assert_eq!(
            tree.get_with(&tree.identity, "alice", name)
                .expect_success("the recovery key opens a recoverable entry")
                .stdout,
            held,
            "{name}"
        );
    }
    for name in ["plain", "minted--production"] {
        assert!(!alice(name).is_empty(), "alice cannot read {name}");
        tree.get_with(&tree.identity, "alice", name)
            .expect_refusal("the recovery key opened an entry that does not name it");
    }
    assert!(
        tree.fixture
            .repo
            .join("secrets/safix/shared/alice,bob,offsite/secrets.yaml")
            .exists()
    );
    let opens = tree.run(&["check", "--json"]).json()["recoveryKeys"][0]["opens"].clone();
    let teams: Vec<&str> = opens
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["name"] == "team")
        .map(|entry| entry["user"].as_str().unwrap())
        .collect();
    assert_eq!(
        teams,
        ["alice", "bob"],
        "each carrier of a shared entry is named"
    );
    assert_eq!(
        opens
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["name"] == "granted")
            .count(),
        1,
        "a granted entry is one value, named under whoever declares it"
    );
}

/// A raw age entry made recoverable: the old file is named, by its path, with
/// the command that reads it.
#[test]
fn a_raw_age_entry_that_moves_is_named_with_an_age_command() {
    let tree = Tree::new();
    tree.declare("[profiles.default]\nRAW = { held_by = \"alice\", format = \"age\" }\n");
    tree.fix();
    tree.set("alice", "raw", "CANARY-raw");
    tree.declare(
        "[profiles.default]\nRAW = { held_by = \"alice\", format = \"age\", recoverable_by = [\"offsite\"] }\n",
    );
    tree.fix();
    let changed = findings(&tree.run(&["check", "--json"]), CHANGED);
    assert_eq!(
        commands(&changed[0], "age --decrypt"),
        [
            "age --decrypt --identity <identity file> secrets/safix/users/alice/raw.age | safix set alice raw"
        ]
    );
    assert_eq!(
        commands(&changed[0], "git rm"),
        ["git rm -- secrets/safix/users/alice/raw.age"]
    );
}

/// Each misuse is refused before anything is written, naming the mistake.
#[test]
fn a_misused_recovery_key_is_refused() {
    let tree = Tree::new();
    let key = |name: &str, recipient: &str| {
        format!("[recovery_keys.{name}]\nrecipient = \"{recipient}\"\nnote = \"n\"\n\n")
    };
    let offsite = key("offsite", &tree.offsite);
    let entry =
        |fields: &str| format!("[profiles.default]\nTOKEN = {{ held_by = \"alice\", {fields} }}\n");
    let named = entry("recoverable_by = [\"offsite\"]");
    for (keys, profiles, says) in [
        (
            String::new(),
            named.clone(),
            "`recoverable_by` names 'offsite', which [recovery_keys] does not declare",
        ),
        (
            key("bob", &tree.offsite),
            named.replace("offsite", "bob"),
            "users and recovery keys share one name space",
        ),
        (
            key("offsite", &tree.fixture.bob),
            named,
            "a recovery key opens only the entries that name it",
        ),
        (
            offsite,
            entry("shared_with = [\"offsite\"]"),
            "a recovery key, which holds nothing; name it in `recoverable_by`",
        ),
    ] {
        tree.declare_with(&keys, &profiles);
        let refused = tree
            .run(&["fix", "--yes"])
            .expect_refusal("a misused recovery key was accepted");
        refused.says(says);
        let coded = tree
            .fixture
            .run_graphical_env(&["fix", "--yes"], &[NO_NIX]);
        assert_eq!(coded.refusal_code(), "declaration_invalid");
    }
}
