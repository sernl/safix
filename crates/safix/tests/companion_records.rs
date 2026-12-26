//! The record a two-way mapping keeps of its last agreement in a companion
//! secret, on every secret server, cloud secret store and config store that
//! keeps one.
//!
//! `agreement_record.rs` holds the record's rules on the password managers;
//! this holds each of these stores to the same record, and to a converged run
//! writing none. A record is salted, so a run that wrote one again would leave
//! another behind: comparing everything a stand-in holds before and after a run
//! says whether that run wrote anything.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};

use harness::{ALICE_FILE, Fixture, Run, borrowed};
use safix_core::target_report::StoreTarget;
use serde_json::{Value, json};

const AGREED: &str = "agreed-on-both";

/// What a release before the salted format recorded for [`AGREED`], its
/// SHA-256 taken with `sha256sum`.
const UNSALTED: &str =
    "safix-sync-v1 9c9c54cbd8db68a55776ffd1336673babd6a0a52d9716ce95646c5a551e1a606";

/// Which stand-in keeps one store's secrets, and in what shape.
#[derive(Clone, Copy)]
enum Kept {
    Bao,
    Secret,
    Parameter,
    Cloud(&'static str),
    Doppler,
    Infisical,
}

struct Store {
    target: StoreTarget,
    kept: Kept,
    /// The mapped secret's name in the stand-in, and its companion's.
    names: [&'static str; 2],
}

const fn store(
    target: StoreTarget,
    kept: Kept,
    name: &'static str,
    companion: &'static str,
) -> Store {
    Store {
        target,
        kept,
        names: [name, companion],
    }
}

/// Every store of `secret_store` that keeps a companion.
const STORES: [Store; 9] = [
    store(
        StoreTarget::OpenBao,
        Kept::Bao,
        "apps/db",
        "apps/db.safix-sync-state",
    ),
    store(
        StoreTarget::HashicorpVault,
        Kept::Bao,
        "apps/db",
        "apps/db.safix-sync-state",
    ),
    store(
        StoreTarget::AwsSecretsManager,
        Kept::Secret,
        "app/db",
        "app/db.safix-sync-state",
    ),
    store(
        StoreTarget::AwsParameterStore,
        Kept::Parameter,
        "/app/db",
        "/app/db.safix-sync-state",
    ),
    store(
        StoreTarget::GoogleSecretManager,
        Kept::Cloud("GCLOUD"),
        "app-db",
        "app-db-safix-sync-state",
    ),
    store(
        StoreTarget::AzureKeyVault,
        Kept::Cloud("AZ"),
        "app-db",
        "app-db-safix-sync-state",
    ),
    store(
        StoreTarget::ScalewaySecretManager,
        Kept::Cloud("SCW"),
        "/app/db",
        "/app/db-safix-sync-state",
    ),
    store(
        StoreTarget::Doppler,
        Kept::Doppler,
        "DB_PASSWORD",
        "DB_PASSWORD_SAFIX_SYNC_STATE",
    ),
    store(
        StoreTarget::Infisical,
        Kept::Infisical,
        "DB_PASSWORD",
        "DB_PASSWORD_SAFIX_SYNC_STATE",
    ),
];

impl Store {
    fn word(&self) -> &'static str {
        self.target.word()
    }

    fn settings(&self) -> Value {
        match self.target {
            StoreTarget::OpenBao | StoreTarget::HashicorpVault => json!({ "mount": "secret" }),
            StoreTarget::GoogleSecretManager => json!({ "project": "example" }),
            StoreTarget::AzureKeyVault => json!({ "vault": "example" }),
            StoreTarget::ScalewaySecretManager => json!({ "project": "p1", "region": "fr-par" }),
            StoreTarget::Doppler => json!({ "project": "backend", "config": "prd" }),
            StoreTarget::Infisical => json!({
                "address": "https://infisical.example.com",
                "project": "p-1",
                "environment": "prod",
                "path": "/backend",
            }),
            _ => json!({ "region": "us-east-1" }),
        }
    }

    fn side(&self) -> Value {
        match self.target {
            StoreTarget::OpenBao | StoreTarget::HashicorpVault => {
                json!({ "name": self.names[0], "key": "password" })
            }
            StoreTarget::ScalewaySecretManager => json!({ "name": "db", "path": "/app" }),
            _ => json!({ "name": self.names[0] }),
        }
    }

    /// Both sides holding [`AGREED`], and a first run's record beside it.
    fn converged(&self) -> Fixture {
        let mut fixture = Fixture::new();
        fixture.seed_output("token", ALICE_FILE);
        fixture.store_settings_are(self.word(), self.settings());
        fixture.seed_store_mapping(
            self.word(),
            "db",
            "two-way",
            ("alice", "token"),
            &self.side(),
            &json!({}),
        );
        fixture
            .set("alice", "token", AGREED)
            .expect_success("seeding safix's side");
        self.sync(&fixture)
            .expect_success("the first run fills the store");
        fixture
    }

    fn sync(&self, fixture: &Fixture) -> Run {
        let environment = match self.kept {
            Kept::Bao if self.target == StoreTarget::OpenBao => fixture.openbao_env(),
            Kept::Bao => fixture.hashicorp_vault_env(),
            Kept::Secret | Kept::Parameter => fixture.aws_env(),
            Kept::Cloud(tool) => fixture.cloud_env(tool),
            Kept::Doppler => fixture.doppler_env(),
            Kept::Infisical => fixture.infisical_env(),
        };
        fixture.run_sync(&["sync", self.word()], "", &borrowed(&environment))
    }

    fn spool(&self, fixture: &Fixture) -> PathBuf {
        match self.kept {
            Kept::Bao => fixture.bao_spool(),
            Kept::Secret | Kept::Parameter => fixture.aws_spool(),
            Kept::Cloud(tool) => fixture.cloud_spool(tool),
            Kept::Doppler => fixture.doppler_spool(),
            Kept::Infisical => fixture.infisical_spool(),
        }
    }

    /// What the stand-in holds at a name, its newest version.
    fn held(&self, fixture: &Fixture, name: &str) -> String {
        match self.kept {
            Kept::Bao => fixture.bao_holds(name).unwrap()["data"]["password"]
                .as_str()
                .unwrap()
                .to_owned(),
            Kept::Secret => fixture.aws_holds("sm", name).pop().unwrap(),
            Kept::Parameter => fixture.aws_holds("ssm", name).pop().unwrap(),
            Kept::Cloud(tool) => fixture.cloud_holds(tool, name).unwrap().pop().unwrap(),
            Kept::Doppler | Kept::Infisical => self.config(fixture)[name]["value"]
                .as_str()
                .unwrap()
                .to_owned(),
        }
    }

    fn config(&self, fixture: &Fixture) -> Value {
        let file = self.spool(fixture).join("held.json");
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
    }

    /// Another writer's `value` at a name, as a version after those held.
    fn put(&self, fixture: &Fixture, name: &str, value: &str) {
        let after = |mut held: Vec<String>| {
            held.push(value.to_owned());
            held
        };
        match self.kept {
            Kept::Bao => {
                let version = fixture.bao_holds(name).unwrap()["version"]
                    .as_u64()
                    .unwrap();
                fixture.bao_seed(
                    name,
                    version.saturating_add(1),
                    &json!({ "password": value }),
                );
            }
            Kept::Secret => {
                let versions = after(fixture.aws_holds("sm", name));
                fixture.aws_seed_secret(name, &texts(&versions));
            }
            Kept::Parameter => {
                let versions = after(fixture.aws_holds("ssm", name));
                fixture.aws_seed_parameter(name, "SecureString", &texts(&versions));
            }
            Kept::Cloud(tool) => {
                let versions = after(fixture.cloud_holds(tool, name).unwrap());
                fixture.cloud_seed(tool, name, &texts(&versions));
            }
            Kept::Doppler | Kept::Infisical => {
                let mut config = self.config(fixture);
                config[name]["value"] = json!(value);
                let file = self.spool(fixture).join("held.json");
                std::fs::write(file, config.to_string()).unwrap();
            }
        }
    }
}

fn texts(held: &[String]) -> Vec<&str> {
    held.iter().map(String::as_str).collect()
}

/// Everything a stand-in keeps but its list of invocations: the secrets with
/// their versions, and its record of the writes it took.
fn everything(spool: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut pending = vec![spool.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().unwrap() != "argv" {
                let held = std::fs::read_to_string(&path).unwrap();
                found.push((path, held));
            }
        }
    }
    found.sort();
    found
}

/// Every companion holds the salted record, and a second run over sides that
/// agree writes nothing at all.
#[test]
fn a_companion_holds_the_salted_record_and_a_converged_run_writes_nothing() {
    for store in STORES {
        let word = store.word();
        let fixture = store.converged();
        let [name, companion] = store.names;
        assert_eq!(store.held(&fixture, name), AGREED, "{word}");
        let record = store.held(&fixture, companion);
        assert!(
            record.starts_with("safix-sync-v2 m=19456,t=2,p=1 "),
            "{word}: {record}"
        );
        assert!(!record.contains(AGREED), "{word}: {record}");
        let before = everything(&store.spool(&fixture));

        store
            .sync(&fixture)
            .expect_success("a second run over agreeing sides");
        assert_eq!(
            everything(&store.spool(&fixture)),
            before,
            "{word}: a converged run wrote"
        );
    }
}

/// The record says which side moved, on both sides in turn, and a run that
/// writes the agreement replaces it.
#[test]
fn a_companion_says_which_side_moved_and_is_replaced_by_the_run_that_writes() {
    for store in STORES {
        let word = store.word();
        let fixture = store.converged();
        let [name, companion] = store.names;
        let first = store.held(&fixture, companion);

        store.put(&fixture, name, "moved-in-the-store");
        store.sync(&fixture).expect_success("the store moved");
        assert_eq!(
            fixture.value(ALICE_FILE, "token"),
            "moved-in-the-store",
            "{word}"
        );
        let second = store.held(&fixture, companion);
        assert!(second.starts_with("safix-sync-v2 "), "{word}: {second}");
        assert_ne!(second, first, "{word}");

        fixture
            .set("alice", "token", "moved-in-safix")
            .expect_success("changing safix's side");
        store.sync(&fixture).expect_success("safix moved");
        assert_eq!(store.held(&fixture, name), "moved-in-safix", "{word}");
    }
}

/// A record an earlier release wrote still says which side moved, survives a
/// run that writes nothing, and is replaced by one that does.
#[test]
fn an_unsalted_companion_is_honoured_and_replaced_only_by_a_run_that_writes() {
    for store in STORES {
        let word = store.word();
        let fixture = store.converged();
        let [name, companion] = store.names;
        store.put(&fixture, companion, UNSALTED);

        store
            .sync(&fixture)
            .expect_success("both sides still agree");
        assert_eq!(store.held(&fixture, companion), UNSALTED, "{word}");

        store.put(&fixture, name, "moved-in-the-store");
        store
            .sync(&fixture)
            .expect_success("the unsalted record says which side moved");
        assert_eq!(
            fixture.value(ALICE_FILE, "token"),
            "moved-in-the-store",
            "{word}"
        );
        let record = store.held(&fixture, companion);
        assert!(record.starts_with("safix-sync-v2 "), "{word}: {record}");
    }
}
