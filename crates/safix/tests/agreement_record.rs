//! The record a two-way mapping keeps of its last agreement, on every store
//! that keeps one: a `KeePassXC`, `pass`, `LastPass` or Secret Service companion,
//! and a hidden field on a Bitwarden or 1Password item.
//!
//! Each store holds one entry of its own here, so no two mappings are judged
//! together and every claim is made of all six stores in one run. A record is
//! salted, so two writes of one agreement differ: comparing a store's record
//! before and after a run says whether that run wrote it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::{Value, json};

const DATABASE_PASSWORD: &str = "fixture-database-password";
const VAULT: &str = "fixture-vault";
const STATE: &str = "safix-sync-state";

/// The seven bytes whose SHA-256, taken with `sha256sum`, [`UNSALTED`] holds.
const AGREED: &str = "fixture";

/// What a release before the salted format recorded for [`AGREED`].
const UNSALTED: &str =
    "safix-sync-v1 f16d05ec6b29248d2c61adb1e9263f78e4f7bace1b955014a2d17872cfe4064d";

const STORES: [Store; 6] = [
    Store::Keepassxc,
    Store::Pass,
    Store::Bitwarden,
    Store::OnePassword,
    Store::LastPass,
    Store::SecretService,
];

#[derive(Clone, Copy, Debug)]
enum Store {
    Keepassxc,
    Pass,
    Bitwarden,
    OnePassword,
    LastPass,
    SecretService,
}

/// A store's side of its mapping: the value, and the record of the agreement.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    value: String,
    record: String,
}

fn text(held: &Value) -> String {
    held.as_str().unwrap().to_owned()
}

fn to_hex(value: &str) -> String {
    use std::fmt::Write as _;

    value.bytes().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn from_hex(value: &str) -> String {
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

impl Store {
    fn entry(self) -> &'static str {
        match self {
            Self::Keepassxc => "in-keepassxc",
            Self::Pass => "in-pass",
            Self::Bitwarden => "in-bitwarden",
            Self::OnePassword => "in-onepassword",
            Self::LastPass => "in-lastpass",
            Self::SecretService => "in-secret-service",
        }
    }

    fn declare(self, fixture: &mut Fixture) {
        let entry = self.entry();
        let safix = ("alice", entry);
        fixture.seed_output(entry, ALICE_FILE);
        match self {
            Self::Keepassxc => {
                fixture.seed_sync_mapping(entry, "two-way", safix, "api", json!({}));
            }
            Self::Pass => fixture.seed_pass_mapping(entry, "two-way", safix, "api", json!({})),
            Self::Bitwarden => {
                fixture.seed_bitwarden_mapping(entry, "two-way", safix, None, "api", json!({}));
            }
            Self::OnePassword => {
                fixture.seed_onepassword_mapping(entry, "two-way", safix, VAULT, "api", json!({}));
            }
            Self::LastPass => fixture.seed_store_mapping(
                "lastpass",
                entry,
                "two-way",
                safix,
                &json!({ "name": "safix/api" }),
                &json!({}),
            ),
            Self::SecretService => fixture.seed_store_mapping(
                "secret-service",
                entry,
                "two-way",
                safix,
                &json!({ "attributes": { "service": "api" }, "label": null }),
                &json!({}),
            ),
        }
    }

    fn held(self, fixture: &Fixture) -> Held {
        let (value, record) = match self {
            Self::Keepassxc => (
                fixture.store_holds("safix/api").unwrap(),
                fixture.store_holds(&format!("safix/api.{STATE}")).unwrap(),
            ),
            Self::Pass => (
                fixture.pass_holds("api").unwrap(),
                fixture.pass_holds(&format!("api.{STATE}")).unwrap(),
            ),
            Self::Bitwarden => {
                let item: Value =
                    serde_json::from_str(&fixture.bitwarden_holds("api").unwrap()).unwrap();
                let fields = item["fields"].as_array().unwrap();
                let state = fields.iter().find(|field| field["name"] == STATE).unwrap();
                (text(&item["login"]["password"]), text(&state["value"]))
            }
            Self::OnePassword => {
                let item: Value =
                    serde_json::from_str(&fixture.onepassword_holds(VAULT, "api").unwrap())
                        .unwrap();
                let field = |id: &str| {
                    let fields = item["fields"].as_array().unwrap();
                    text(&fields.iter().find(|field| field["id"] == id).unwrap()["value"])
                };
                (field("password"), field(STATE))
            }
            Self::LastPass => {
                let password =
                    |name: &str| text(&fixture.lastpass_account(name).unwrap()["password"]);
                (
                    password("safix/api"),
                    password(&format!("safix/api.{STATE}")),
                )
            }
            Self::SecretService => {
                let items = keyring(fixture);
                let find = |attribute: &str| {
                    let item = items.iter().find(|item| item[1].get(attribute).is_some());
                    from_hex(item.unwrap()[2].as_str().unwrap())
                };
                (find("service"), find(STATE))
            }
        };
        Held {
            value: value.trim_end_matches('\n').to_owned(),
            record: record.trim_end_matches('\n').to_owned(),
        }
    }

    /// Replace what the store holds, as something other than safix would.
    fn put(self, fixture: &Fixture, held: &Held) {
        match self {
            Self::Keepassxc => {
                fixture.store_seed("safix/api", &held.value);
                fixture.store_seed(&format!("safix/api.{STATE}"), &held.record);
            }
            Self::Pass => {
                fixture.pass_seed("api", &held.value);
                fixture.pass_seed(&format!("api.{STATE}"), &held.record);
            }
            Self::Bitwarden => {
                let mut item: Value =
                    serde_json::from_str(&fixture.bitwarden_holds("api").unwrap()).unwrap();
                item["login"]["password"] = json!(held.value);
                for field in item["fields"].as_array_mut().unwrap() {
                    if field["name"] == STATE {
                        field["value"] = json!(held.record);
                    }
                }
                let object = item.as_object_mut().unwrap();
                for spliced in ["id", "name", "folder", "folderId"] {
                    object.remove(spliced);
                }
                fixture.bitwarden_seed(None, "api", &item);
            }
            Self::OnePassword => {
                let mut item: Value =
                    serde_json::from_str(&fixture.onepassword_holds(VAULT, "api").unwrap())
                        .unwrap();
                for field in item["fields"].as_array_mut().unwrap() {
                    if field["id"] == "password" {
                        field["value"] = json!(held.value);
                    } else if field["id"] == STATE {
                        field["value"] = json!(held.record);
                    }
                }
                fixture.onepassword_seed_item(VAULT, "api", &item);
            }
            Self::LastPass => {
                let state = format!("safix/api.{STATE}");
                for (id, account) in fixture.lastpass_accounts() {
                    let name = text(&account["fullname"]);
                    if name == "safix/api" {
                        fixture.lastpass_has(&id, &name, &held.value);
                    } else if name == state {
                        fixture.lastpass_has(&id, &name, &held.record);
                    }
                }
            }
            Self::SecretService => {
                let mut items = keyring(fixture);
                for item in &mut items {
                    let state = item[1].get(STATE).is_some();
                    item[2] = json!(to_hex(if state { &held.record } else { &held.value }));
                }
                std::fs::write(
                    fixture.secret_service_spool().join("keyring.json"),
                    serde_json::to_string(&items).unwrap(),
                )
                .unwrap();
            }
        }
    }
}

fn keyring(fixture: &Fixture) -> Vec<Value> {
    let spool = fixture.secret_service_spool().join("keyring.json");
    serde_json::from_str(&std::fs::read_to_string(spool).unwrap()).unwrap()
}

fn sync(fixture: &Fixture) -> Run {
    let mut environment = fixture.bitwarden_env();
    environment.extend(fixture.store_env());
    environment.extend(fixture.onepassword_env());
    environment.extend(fixture.pass_env());
    environment.extend(fixture.lastpass_env());
    environment.extend(fixture.secret_service_env());
    environment.push((
        "SAFIX_CARD_STUB_DB_PASSWORD".to_owned(),
        DATABASE_PASSWORD.to_owned(),
    ));
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(&["sync"], &format!("{DATABASE_PASSWORD}\n"), &borrowed)
}

/// Every store after a first run: [`AGREED`] on both sides, and the agreement
/// recorded.
fn converged() -> Fixture {
    let mut fixture = Fixture::new();
    for store in STORES {
        store.declare(&mut fixture);
    }
    fixture.pass_store_exists();
    for store in STORES {
        fixture
            .set("alice", store.entry(), AGREED)
            .expect_success("seeding safix's side");
    }
    sync(&fixture).expect_success("the first run fills every store");
    fixture
}

fn all(fixture: &Fixture) -> Vec<Held> {
    STORES.iter().map(|store| store.held(fixture)).collect()
}

/// Give every store `value` and leave its record as it is.
fn move_every_store(fixture: &Fixture, value: &str) {
    for store in STORES {
        let held = Held {
            value: value.to_owned(),
            ..store.held(fixture)
        };
        store.put(fixture, &held);
    }
}

fn record_every(fixture: &Fixture, record: &str) {
    for store in STORES {
        let held = Held {
            record: record.to_owned(),
            ..store.held(fixture)
        };
        store.put(fixture, &held);
    }
}

#[test]
fn an_agreement_is_recorded_salted_and_a_converged_run_writes_none() {
    let fixture = converged();
    let first = all(&fixture);
    for (store, held) in STORES.iter().zip(&first) {
        assert_eq!(held.value, AGREED, "{store:?}");
        assert!(
            held.record.starts_with("safix-sync-v2 m=19456,t=2,p=1 "),
            "{store:?}: {}",
            held.record
        );
        assert!(!held.record.contains(AGREED), "{store:?}");
        assert!(
            !held.record.contains(&UNSALTED["safix-sync-v1 ".len()..]),
            "{store:?} holds the unsalted digest"
        );
    }
    // One value in six stores, and no two records of it alike.
    let mut records: Vec<&str> = first.iter().map(|held| held.record.as_str()).collect();
    records.sort_unstable();
    records.dedup();
    assert_eq!(records.len(), STORES.len(), "two stores share a salt");

    sync(&fixture).expect_success("a second run over agreeing sides");
    assert_eq!(all(&fixture), first, "a converged run wrote a store");
}

#[test]
fn a_store_that_moved_is_followed_and_its_record_replaced() {
    let fixture = converged();
    let first = all(&fixture);
    move_every_store(&fixture, "moved-in-the-store");

    sync(&fixture).expect_success("one side moved");
    let second = all(&fixture);
    for ((store, before), after) in STORES.iter().zip(&first).zip(&second) {
        assert_eq!(
            fixture.value(ALICE_FILE, store.entry()),
            "moved-in-the-store",
            "{store:?}"
        );
        assert_eq!(after.value, "moved-in-the-store", "{store:?}");
        assert!(after.record.starts_with("safix-sync-v2 "), "{store:?}");
        assert_ne!(after.record, before.record, "{store:?}");
    }

    // safix moves next, and the record just written is what says so.
    for store in STORES {
        fixture
            .set("alice", store.entry(), "moved-in-safix")
            .expect_success("changing safix's side");
    }
    sync(&fixture).expect_success("the other side moved");
    for (store, held) in STORES.iter().zip(all(&fixture)) {
        assert_eq!(held.value, "moved-in-safix", "{store:?}");
    }
}

#[test]
fn both_sides_moved_is_a_conflict_that_writes_neither_side_nor_the_record() {
    let fixture = converged();
    move_every_store(&fixture, "moved-in-the-store");
    for store in STORES {
        fixture
            .set("alice", store.entry(), "moved-in-safix")
            .expect_success("changing safix's side");
    }
    let before = all(&fixture);

    let run = sync(&fixture).expect_refusal("both sides moved");
    assert_eq!(
        run.combined().matches("two-way  conflict").count(),
        STORES.len()
    );
    assert_eq!(all(&fixture), before);
    for store in STORES {
        assert_eq!(fixture.value(ALICE_FILE, store.entry()), "moved-in-safix");
    }
}

#[test]
fn an_unsalted_record_is_honoured_and_replaced_only_by_a_run_that_writes() {
    let fixture = converged();
    record_every(&fixture, UNSALTED);

    sync(&fixture).expect_success("both sides still agree");
    for (store, held) in STORES.iter().zip(all(&fixture)) {
        assert_eq!(held.record, UNSALTED, "{store:?}: an idle run wrote");
    }

    move_every_store(&fixture, "moved-in-the-store");
    sync(&fixture).expect_success("the unsalted record says which side moved");
    for (store, held) in STORES.iter().zip(all(&fixture)) {
        assert_eq!(
            fixture.value(ALICE_FILE, store.entry()),
            "moved-in-the-store",
            "{store:?}"
        );
        assert!(
            held.record.starts_with("safix-sync-v2 "),
            "{store:?}: {}",
            held.record
        );
    }
}

#[test]
fn a_newer_agreement_is_refused_even_when_values_agree() {
    let fixture = converged();
    record_every(&fixture, "safix-sync-v99 future");
    let before = all(&fixture);
    let run = sync(&fixture).expect_refusal("unknown agreement format");
    assert_eq!(
        run.combined().matches("upgrade safix").count(),
        STORES.len()
    );
    assert_eq!(all(&fixture), before);
}

/// A record that does not read is refused by name rather than taken for an
/// absent one, and nothing is written.
#[test]
fn a_damaged_record_or_one_from_another_release_is_refused() {
    let fixture = converged();
    move_every_store(&fixture, "moved-in-the-store");
    for damaged in [
        "safix-sync-v3 m=19456,t=2,p=1 00 00",
        "safix-sync-v2 m=19456,t=2,p=1 00 00",
        "safix-sync-v2 m=4194304,t=2,p=1 00000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000000",
        "safix-sync-v1 abcdef",
    ] {
        record_every(&fixture, damaged);
        let before = all(&fixture);
        let run = sync(&fixture).expect_refusal("a record nothing reads");
        assert_eq!(
            run.combined().matches("cannot be read: ").count(),
            STORES.len(),
            "{damaged}: {}",
            run.combined()
        );
        assert_eq!(all(&fixture), before, "{damaged}");
        for store in STORES {
            assert_eq!(fixture.value(ALICE_FILE, store.entry()), AGREED);
        }
    }
}
