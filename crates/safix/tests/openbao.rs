//! `safix sync openbao`, `safix sync hashicorp-vault` and `safix audit`,
//! driven against a modelled KV version 2 server and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; the client is
//! `tests/support/bao-stub.rs`, whose header says where each of its answers was
//! recorded. The stub fails any invocation whose argument vector or environment
//! carries a value it holds or a line of its spool's `forbidden` file, any `kv`
//! verb but get, put, patch and list, and any write without `-cas`, so a run
//! that succeeds here has sent no value on the command line, deleted nothing and
//! written only under check-and-set. `openbao_cli.rs` holds the same vectors to
//! the real `bao` against a `bao server -dev`.
//!
//! `harness::refuse_a_real_secret_server` is the structural guard: a run
//! declaring either target whose client variable does not name the stub fails
//! before a process is spawned, which is why every run below takes its
//! environment from [`Fixture::openbao_env`] or [`Fixture::hashicorp_vault_env`].

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::json;

/// No prompt on this path: the client's token is the operator's own.
const NOTHING_TO_FEED: &str = "";

/// alice's `db-password`, mapped to `apps/db#password` in `OpenBao` with `mode`,
/// and her safix value set to `value`.
fn declared(target: &str, mode: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.store_settings_are(target, json!({ "mount": "secret" }));
    fixture.seed_store_mapping(
        target,
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "name": "apps/db", "key": "password" }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.openbao_env();
    environment.extend(
        switches
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(arguments, NOTHING_TO_FEED, &borrowed)
}

fn sync(fixture: &Fixture, switches: &[(&str, &str)]) -> Run {
    run(fixture, &["sync", "openbao"], switches)
}

/// Every invocation the stub saw used only the verbs that cannot delete.
fn nothing_was_deleted(fixture: &Fixture) {
    for vector in fixture.bao_recorded("argv") {
        assert!(
            vector.starts_with("token lookup ")
                || vector.starts_with("kv get ")
                || vector.starts_with("kv put ")
                || vector.starts_with("kv patch ")
                || vector.starts_with("kv list "),
            "safix ran {vector:?}"
        );
    }
}

/// A push creates the secret under `-cas=0`, with the value on standard input
/// byte for byte, and no argument vector or environment ever carries it.
#[test]
fn a_push_creates_the_secret_and_the_value_never_reaches_a_vector() {
    let fixture = declared("openbao", "safix-to-openbao", "pushed-s3cret\n");
    // The stub fails an invocation carrying any line of this file.
    std::fs::create_dir_all(fixture.bao_spool()).unwrap();
    std::fs::write(fixture.bao_spool().join("forbidden"), "pushed-s3cret\n").unwrap();

    sync(&fixture, &[]).expect_success("a push into an empty mount");

    let held = fixture
        .bao_holds("apps/db")
        .expect("the secret was not created");
    assert_eq!(held["version"], json!(1));
    assert_eq!(held["data"], json!({ "password": "pushed-s3cret\n" }));
    let vectors = fixture.bao_recorded("argv");
    assert!(
        vectors.iter().any(|vector| vector.starts_with("kv put ")
            && vector.contains("-cas=0")
            && vector.ends_with("apps/db password=-")),
        "no create under -cas=0 reading its value from standard input: {vectors:?}"
    );
    for vector in &vectors {
        assert!(
            !vector.contains("pushed-s3cret"),
            "{vector:?} carries the value"
        );
    }
    nothing_was_deleted(&fixture);
}

/// A change patches the mapped key on top of the version read and leaves the
/// secret's other keys as another writer left them.
#[test]
fn a_change_patches_its_key_and_keeps_the_others() {
    let fixture = declared("openbao", "safix-to-openbao", "rotated");
    fixture.bao_seed(
        "apps/db",
        4,
        &json!({ "user": "db-admin", "password": "before" }),
    );

    sync(&fixture, &[]).expect_success("a push onto an existing secret");

    let held = fixture.bao_holds("apps/db").unwrap();
    assert_eq!(held["version"], json!(5));
    assert_eq!(
        held["data"],
        json!({ "user": "db-admin", "password": "rotated" })
    );
    assert!(
        fixture
            .bao_recorded("argv")
            .iter()
            .any(|vector| vector.starts_with("kv patch ") && vector.contains("-cas=4")),
        "the change was not a patch on top of version 4"
    );
    nothing_was_deleted(&fixture);
}

/// A secret another writer changed between this run's read and its write is
/// refused by check-and-set, and the other writer's secret is left as it is.
#[test]
fn a_secret_changed_after_the_read_is_refused_and_kept() {
    let fixture = declared("openbao", "safix-to-openbao", "ours");
    fixture.bao_seed("apps/db", 2, &json!({ "password": "theirs" }));

    let refused = sync(&fixture, &[("SAFIX_BAO_STUB_MOVES", "apps/db")])
        .expect_refusal("a write onto a secret that moved after the read");
    refused.says("changed after this run read it");

    let held = fixture.bao_holds("apps/db").unwrap();
    assert_eq!(
        held["version"],
        json!(3),
        "the other writer's version is gone"
    );
    assert_eq!(held["data"], json!({ "password": "theirs" }));
    assert_eq!(
        fixture.bao_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A server that keeps something other than the value sent fails the run on
/// both targets, saying so, and no agreement is remembered for it.
#[test]
fn a_write_that_reads_back_differently_is_reported() {
    for target in ["openbao", "hashicorp-vault"] {
        let fixture = declared(target, "two-way", "sent-value");
        let mut environment = if target == "openbao" {
            fixture.openbao_env()
        } else {
            fixture.hashicorp_vault_env()
        };
        environment.push((String::from("SAFIX_BAO_STUB_GARBLES"), String::from("1")));
        let borrowed: Vec<(&str, &str)> = environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();

        fixture
            .run_sync(&["sync", target], NOTHING_TO_FEED, &borrowed)
            .expect_refusal("a write the server changed")
            .says("did not return the value that was sent")
            .silent_about("sent-value");

        assert_eq!(
            fixture.bao_holds("apps/db").unwrap()["data"],
            json!({ "password": "sent-value!" })
        );
        assert!(fixture.bao_holds("apps/db.safix-sync-state").is_none());
        assert!(
            fixture
                .bao_recorded("argv")
                .iter()
                .any(|vector| vector.starts_with("kv get ") && vector.contains("-version=1")),
            "the write was not read back by its version"
        );
    }
}

/// A pull copies the store's value into safix and writes nothing to the store.
#[test]
fn a_pull_writes_the_stores_value_into_safix() {
    let fixture = declared("openbao", "openbao-to-safix", "safix-before");
    fixture.bao_seed("apps/db", 1, &json!({ "password": "from-the-server" }));

    sync(&fixture, &[]).expect_success("a pull from the server");

    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "from-the-server");
    assert_eq!(
        fixture.bao_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A backup never overwrites a secret holding a different value.
#[test]
fn a_backup_never_overwrites_a_differing_secret() {
    let fixture = declared("openbao", "backup", "safix-copy");
    fixture.bao_seed("apps/db", 1, &json!({ "password": "the-servers-own" }));

    sync(&fixture, &[]).expect_refusal("a backup meeting a differing secret");

    assert_eq!(
        fixture.bao_holds("apps/db").unwrap()["data"],
        json!({ "password": "the-servers-own" })
    );
    assert_eq!(
        fixture.bao_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A token the server does not accept is refused before any mapping is read,
/// naming the login the operator runs.
#[test]
fn a_signed_out_client_is_refused_naming_the_login() {
    let fixture = declared("openbao", "safix-to-openbao", "unsent");

    let refused = sync(&fixture, &[("SAFIX_BAO_STUB_SIGNED_OUT", "1")])
        .expect_refusal("a run with a token the server refuses");
    refused.says("not authenticated").says("bao login");

    let vectors = fixture.bao_recorded("argv");
    assert_eq!(
        vectors.len(),
        1,
        "a mapping was read after the preflight: {vectors:?}"
    );
    assert!(vectors[0].starts_with("token lookup "));
    assert!(fixture.bao_holds("apps/db").is_none());
}

/// A sealed server is refused before any mapping is read, naming the unseal.
#[test]
fn a_sealed_server_is_refused_naming_the_unseal() {
    let fixture = declared("openbao", "safix-to-openbao", "unsent");

    let refused = sync(&fixture, &[("SAFIX_BAO_STUB_SEALED", "1")])
        .expect_refusal("a run against a sealed server");
    refused.says("is sealed").says("bao operator unseal");

    assert_eq!(fixture.bao_recorded("argv").len(), 1);
    assert!(fixture.bao_holds("apps/db").is_none());
}

/// A mount answering the way a KV version 1 engine does is refused rather
/// than written without check-and-set.
#[test]
fn a_version_one_mount_is_refused() {
    let fixture = declared("openbao", "safix-to-openbao", "unsent");
    fixture.bao_seed("apps/db", 1, &json!({ "password": "flat" }));

    let refused = sync(&fixture, &[("SAFIX_BAO_STUB_KV1", "1")])
        .expect_refusal("a run against a KV version 1 mount");
    refused.says("KV version 2 only");

    assert_eq!(
        fixture.bao_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// An address that splits into a path and a key two ways is refused, and
/// neither reading is read or written.
#[test]
fn an_address_that_reads_two_ways_is_refused() {
    let mut fixture = declared("openbao", "safix-to-openbao", "unsent");
    fixture.seed_store_mapping(
        "openbao",
        "split",
        "safix-to-openbao",
        ("alice", "db-password"),
        &json!({ "name": "apps#db", "key": "password" }),
        &json!({}),
    );

    let refused = run(&fixture, &["sync", "openbao", "split"], &[])
        .expect_refusal("a mapping whose address reads two ways");
    refused.says("names 2 secrets");

    assert!(
        fixture
            .bao_recorded("argv")
            .iter()
            .all(|vector| !vector.contains("apps#db") && !vector.ends_with(" apps")),
        "one of the two readings was sent to the server"
    );
    assert_eq!(
        fixture.bao_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

#[test]
fn disabling_tls_verification_is_rejected_before_token_lookup() {
    for (target, variable, ca) in [
        ("openbao", "BAO_SKIP_VERIFY", "BAO_CACERT"),
        ("openbao", "VAULT_SKIP_VERIFY", "VAULT_CACERT"),
        ("hashicorp-vault", "VAULT_SKIP_VERIFY", "VAULT_CACERT"),
    ] {
        let f = declared(target, &format!("safix-to-{target}"), "bao-fixture-canary");
        let env = if target == "openbao" {
            f.openbao_env()
        } else {
            f.hashicorp_vault_env()
        };
        let mut env = harness::borrowed(&env);
        for truth in ["1", "true", "T", "True", "TRUE", "t"] {
            env.push((variable, truth));
            f.run_sync(&["sync", target], NOTHING_TO_FEED, &env)
                .expect_refusal("verification disabled")
                .says(variable)
                .says(ca);
            env.pop();
        }
        assert_eq!(f.bao_recorded("argv").len(), 0);
        for falsehood in ["0", "false", "F", "False", "FALSE", "f", ""] {
            env.push((variable, falsehood));
            f.run_sync(&["sync", target], NOTHING_TO_FEED, &env)
                .expect_success("verification enabled");
            env.pop();
        }
    }
}

/// `HashiCorp` Vault takes the same vectors through its own client variable.
#[test]
fn hashicorp_vault_is_written_through_its_own_client() {
    let fixture = declared("hashicorp-vault", "safix-to-hashicorp-vault", "vaulted");
    let environment = fixture.hashicorp_vault_env();
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();

    fixture
        .run_sync(&["sync", "hashicorp-vault"], NOTHING_TO_FEED, &borrowed)
        .expect_success("a push into Vault");

    assert_eq!(
        fixture.bao_holds("apps/db").unwrap()["data"],
        json!({ "password": "vaulted" })
    );
    nothing_was_deleted(&fixture);
}

/// A two-way mapping keeps its agreement in the companion secret, which the
/// audit does not report as a secret nobody declared.
#[test]
fn a_two_way_agreement_lives_in_the_companion_and_is_not_lingering() {
    let mut fixture = declared("openbao", "two-way", "agreed");
    fixture.store_settings_are("openbao", json!({ "mount": "secret", "prefix": "apps/" }));
    fixture.bao_seed("apps/stray", 1, &json!({ "value": "nobody's" }));

    sync(&fixture, &[]).expect_success("the first two-way run");
    assert!(fixture.bao_holds("apps/db.safix-sync-state").is_some());

    let audit = run(&fixture, &["audit", "openbao"], &[]);
    audit
        .says("apps/stray")
        .silent_about("apps/db.safix-sync-state");
    audit.silent_about("agreed");
    nothing_was_deleted(&fixture);
}
