//! One safix entry mapped to `KeePassXC`, Bitwarden and 1Password at once, and
//! `safix sync` converging all three in one run with safix as the hub.
//!
//! sops, age and git are real here as everywhere in this suite; the three
//! stores are the stand-ins `sync_path.rs`, `bitwarden.rs` and
//! `onepassword_path.rs` already drive, each answering its own tool's documented
//! interface. What this suite adds is the claim none of those can make alone:
//! the run judges every mapping of one entry together, so the store that moved
//! is the one every other store converges to, in the same run, and two stores
//! that moved differently are reported and left alone rather than resolved by
//! the order the targets happen to run in.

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
use serde_json::{Value, json};

/// The 1Password vault every mapping here names.
const VAULT: &str = "fixture-vault";

/// The database password the `KeePassXC` stand-in expects, typed on the run's
/// terminal.
const DATABASE_PASSWORD: &str = "fixture-database-password";

/// alice's `api-token`, mapped two-way to an entry in each of the three stores.
fn hub() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("api-token", ALICE_FILE);
    fixture.seed_sync_mapping(
        "kdbx-api",
        "two-way",
        ("alice", "api-token"),
        "alice/api",
        json!({}),
    );
    fixture.seed_bitwarden_mapping(
        "bw-api",
        "two-way",
        ("alice", "api-token"),
        None,
        "api",
        json!({}),
    );
    fixture.seed_onepassword_mapping(
        "op-api",
        "two-way",
        ("alice", "api-token"),
        VAULT,
        "api",
        json!({}),
    );
    fixture
}

/// One bare `safix sync` with every stand-in in place.
fn sync(fixture: &Fixture) -> Run {
    sync_with(fixture, &[])
}

fn sync_with(fixture: &Fixture, extra: &[(&str, &str)]) -> Run {
    let mut environment = fixture.bitwarden_env();
    environment.extend(fixture.store_env());
    environment.extend(fixture.onepassword_env());
    environment.push((
        "SAFIX_CARD_STUB_DB_PASSWORD".to_owned(),
        DATABASE_PASSWORD.to_owned(),
    ));
    environment.extend(
        extra
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(&["sync"], &format!("{DATABASE_PASSWORD}\n"), &borrowed)
}

/// What the Bitwarden stand-in holds as the item's password.
fn bitwarden(fixture: &Fixture) -> String {
    let held: Value = serde_json::from_str(&fixture.bitwarden_holds("api").unwrap()).unwrap();
    held["login"]["password"].as_str().unwrap().to_owned()
}

/// Replace the Bitwarden item's password, as a person on their phone would.
fn edit_bitwarden(fixture: &Fixture, value: &str) {
    let mut held: Value = serde_json::from_str(&fixture.bitwarden_holds("api").unwrap()).unwrap();
    held["login"]["password"] = json!(value);
    let object = held.as_object_mut().unwrap();
    for spliced in ["id", "name", "folder", "folderId"] {
        object.remove(spliced);
    }
    fixture.bitwarden_seed(None, "api", &held);
}

/// What the 1Password stand-in holds as the item's password.
fn onepassword(fixture: &Fixture) -> String {
    let held: Value =
        serde_json::from_str(&fixture.onepassword_holds(VAULT, "api").unwrap()).unwrap();
    held["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["id"] == json!("password"))
        .and_then(|field| field["value"].as_str())
        .unwrap()
        .to_owned()
}

/// Replace the 1Password item's password, keeping every other member.
fn edit_onepassword(fixture: &Fixture, value: &str) {
    let mut held: Value =
        serde_json::from_str(&fixture.onepassword_holds(VAULT, "api").unwrap()).unwrap();
    for field in held["fields"].as_array_mut().unwrap() {
        if field["id"] == json!("password") {
            field["value"] = json!(value);
        }
    }
    fixture.onepassword_seed_item(VAULT, "api", &held);
}

/// The fixture after its first run: safix's value in all three stores, and
/// each store's agreement recorded.
fn converged(value: &str) -> Fixture {
    let fixture = hub();
    fixture
        .set("alice", "api-token", value)
        .expect_success("seeding safix's side");
    sync(&fixture).expect_success("the first run bootstraps every store");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some(value)
    );
    assert_eq!(bitwarden(&fixture), value);
    assert_eq!(onepassword(&fixture), value);
    fixture
}

/// A value changed in one store reaches safix and the other two stores in the
/// same run, and the run after it writes nothing anywhere.
///
/// Run by `safix-hub-one-mover`. Converging the targets one after another,
/// each alone, turns this red: `KeePassXC` is judged before Bitwarden, finds
/// itself agreeing with the safix value Bitwarden is about to replace, and only
/// learns the new value on a second run.
#[test]
fn one_store_that_moved_carries_every_other_store_in_one_run() {
    let fixture = converged("first");
    edit_bitwarden(&fixture, "from-the-phone");

    let run = sync(&fixture).expect_success("one store moved");
    run.says("bw-api  api -> alice.api-token  two-way  pulled");
    run.says("kdbx-api  alice.api-token -> safix/alice/api  two-way  updated");
    run.says("op-api  alice.api-token -> fixture-vault/api  two-way  updated");

    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "from-the-phone");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some("from-the-phone"),
        "the database was left behind by the store that moved"
    );
    assert_eq!(onepassword(&fixture), "from-the-phone");
    assert_eq!(bitwarden(&fixture), "from-the-phone");

    let edits = fixture.bitwarden_invocations().len();
    let again = sync(&fixture).expect_success("nothing moved since");
    again
        .says("kdbx-api  alice.api-token <-> safix/alice/api  two-way  unchanged")
        .says("bw-api  alice.api-token <-> api  two-way  unchanged")
        .says("op-api  alice.api-token <-> fixture-vault/api  two-way  unchanged");
    assert!(
        !fixture
            .bitwarden_invocations()
            .iter()
            .skip(edits)
            .any(|line| line.contains("edit") || line.contains("create")),
        "a run after convergence wrote to the vault"
    );
    for value in ["first", "from-the-phone"] {
        run.silent_about(value);
        again.silent_about(value);
    }
}

/// Two stores that moved to different values are both reported, and nothing is
/// written anywhere for the entry.
///
/// Run by `safix-hub-contest`. Letting the first target judged win turns this
/// red: `KeePassXC` is judged first, so safix and the database would end holding
/// whichever store's value the target order favoured.
#[test]
fn two_stores_that_moved_differently_are_reported_and_left_alone() {
    let fixture = converged("first");
    edit_bitwarden(&fixture, "from-the-phone");
    edit_onepassword(&fixture, "from-the-laptop");

    let run = sync(&fixture).expect_refusal("two stores moved to different values");
    run.says("bw-api  alice.api-token <-> api  two-way  conflict");
    run.says("op-api  alice.api-token <-> fixture-vault/api  two-way  conflict");
    run.says("kdbx-api  alice.api-token <-> safix/alice/api  two-way  conflict");
    run.says("alice.api-token moved in more than one place since the last run: op-api, bw-api.");

    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "first");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some("first")
    );
    assert_eq!(bitwarden(&fixture), "from-the-phone");
    assert_eq!(onepassword(&fixture), "from-the-laptop");
    for value in ["first", "from-the-phone", "from-the-laptop"] {
        run.silent_about(value);
    }
}

/// Two stores that moved to the same value are one change, and the third store
/// converges to it.
#[test]
fn two_stores_that_moved_to_the_same_value_converge_the_third() {
    let fixture = converged("first");
    edit_bitwarden(&fixture, "agreed-elsewhere");
    edit_onepassword(&fixture, "agreed-elsewhere");

    sync(&fixture).expect_success("the movers agree");
    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "agreed-elsewhere");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some("agreed-elsewhere")
    );

    // Both movers' agreements were recorded with the pull, so the next run
    // sees nothing to do rather than a conflict.
    sync(&fixture)
        .expect_success("nothing moved since")
        .says("kdbx-api  alice.api-token <-> safix/alice/api  two-way  unchanged")
        .says("bw-api  alice.api-token <-> api  two-way  unchanged")
        .says("op-api  alice.api-token <-> fixture-vault/api  two-way  unchanged");
}

/// A store that could not be read withholds the entry: the store that moved is
/// not pulled, and no other store is written.
///
/// Run by `safix-hub-unread`. Treating an unreadable mapping as absent turns
/// this red, because the pull and the database write would go ahead while the
/// unread store may hold a second change.
#[test]
fn an_unreadable_store_withholds_the_whole_entry() {
    let fixture = converged("first");
    edit_bitwarden(&fixture, "from-the-phone");

    let run = sync_with(&fixture, &[("SAFIX_OP_STUB_UNKNOWN_VAULT", VAULT)])
        .expect_refusal("one store of the entry could not be read");
    run.says("cannot tell whether that store moved too")
        .says("the mapping 'op-api' of the same entry could not be read");
    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "first");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some("first")
    );
    assert_eq!(bitwarden(&fixture), "from-the-phone");
}

/// A pull-only mapping whose store still holds the old value would be left
/// behind by the store that moved, so the entry is a conflict naming both.
///
/// A `<target>-to-safix` mapping is never written to; converging the others
/// past it would leave the next run pulling the old value straight back.
#[test]
fn a_pull_only_store_left_behind_contests_the_entry() {
    let mut fixture = Fixture::new();
    fixture.seed_output("api-token", ALICE_FILE);
    fixture.seed_sync_mapping(
        "kdbx-api",
        "keepassxc-to-safix",
        ("alice", "api-token"),
        "alice/api",
        json!({}),
    );
    fixture.seed_bitwarden_mapping(
        "bw-api",
        "two-way",
        ("alice", "api-token"),
        None,
        "api",
        json!({}),
    );
    fixture.store_seed("safix/alice/api", "first");
    fixture
        .set("alice", "api-token", "first")
        .expect_success("seeding safix's side");
    sync(&fixture).expect_success("everything agrees and the vault is bootstrapped");
    edit_bitwarden(&fixture, "from-the-phone");

    let run = sync(&fixture).expect_refusal("the database would be left behind");
    run.says("alice.api-token moved in more than one place since the last run: bw-api, kdbx-api.");
    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "first");
    assert_eq!(
        fixture.store_holds("safix/alice/api").as_deref(),
        Some("first")
    );
}

/// `safix audit` puts the entry's three stores side by side.
#[test]
fn audit_shows_one_entry_in_every_store_at_once() {
    let fixture = converged("first");
    edit_bitwarden(&fixture, "from-the-phone");

    let mut environment = fixture.bitwarden_env();
    environment.extend(fixture.store_env());
    environment.extend(fixture.onepassword_env());
    environment.push((
        "SAFIX_CARD_STUB_DB_PASSWORD".to_owned(),
        DATABASE_PASSWORD.to_owned(),
    ));
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let run = fixture
        .run_sync(&["audit"], &format!("{DATABASE_PASSWORD}\n"), &borrowed)
        .expect_refusal("one store differs");
    run.says("across stores:")
        .says("  alice.api-token")
        .says("keepassxc  agrees         safix/alice/api  (kdbx-api)")
        .says("bitwarden  differs        api  (bw-api)")
        .says("1password  agrees         fixture-vault/api  (op-api)");
    assert_eq!(bitwarden(&fixture), "from-the-phone");
    assert_eq!(fixture.value(ALICE_FILE, "api-token"), "first");
}
