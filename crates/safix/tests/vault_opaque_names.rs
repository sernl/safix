//! What a vault's names are, and what the runtime makes of them.
//!
//! The runtime parses no name and computes none: every path and key it joins is
//! a string a projection handed it, so what these tests hold is that the
//! projections agree with one another. The harness stands in for the modules
//! here, and the first test holds it to what they evaluate to.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, SHARED_FILE, vault_file, vault_key};
use serde_json::{Value, json};

/// The rules of a creation-rules text, in an order of their own: the modules
/// sort them by the readable rule, which the text no longer holds.
fn rules(text: &str) -> Vec<String> {
    let mut rules: Vec<String> = text
        .strip_prefix("creation_rules:\n")
        .unwrap()
        .split("\n\n")
        .map(|rule| rule.trim_end().to_owned())
        .collect();
    rules.sort();
    rules
}

/// The harness's placements, audiences, governed files and creation rules for
/// a vault are the ones the modules evaluate to over the same fleet.
///
/// `support/vault-projection.json` is that evaluation, and
/// `checks.safix-vault-fixtures` holds it to the modules, so a fixture can no
/// longer name a file or key in a way no evaluation would.
#[test]
fn the_harness_projects_a_vault_as_the_modules_do() {
    let mut fixture = Fixture::new();
    fixture.seed_shared("fleet-token", SHARED_FILE);
    fixture.seed_public_output("host-key", "public/safix/users/alice/host-key/value");
    let deploy = "secrets/safix/users/alice/deploy-key.age";
    fixture.seed_vault_placement(
        "alice",
        "deploy-key",
        json!({
            "file": deploy, "format": "age", "key": "", "origin": "private",
            "owner": "alice", "shared": false, "generator": null, "public": null,
            "definitionRecord": "state/safix/definitions/alice/deploy-key",
            "stampRecord": "state/safix/definitions/alice/deploy-key.stamps",
            "audienceRecord": "state/safix/definitions/alice/deploy-key.audience",
            "rotation": null,
        }),
    );
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.set_raw_age_audience(deploy, &["alice"], &[&alice]);
    fixture.declare_vault();

    let emitted = |file: &str| -> Value {
        let text = std::fs::read_to_string(fixture.work.join(file)).unwrap();
        serde_json::from_str(
            &text
                .replace(&alice, "age1fixturealice")
                .replace(&bob, "age1fixturebob"),
        )
        .unwrap()
    };
    let evaluated: Value =
        serde_json::from_str(include_str!("support/vault-projection.json")).unwrap();

    assert_eq!(emitted("audiences.json"), evaluated["audiences"]);
    assert_eq!(emitted("governed.json"), evaluated["governedFiles"]);
    assert_eq!(
        rules(emitted("vault-rules.json").as_str().unwrap()),
        rules(evaluated["vaultCreationRulesText"].as_str().unwrap())
    );
    let placements = emitted("placements.json");
    for (user, held) in evaluated["placements"].as_object().unwrap() {
        for (name, fields) in held.as_object().unwrap() {
            // The generator behind the public output holds nothing the harness
            // would seed beside it.
            if name == "host-secret" {
                continue;
            }
            for (field, expected) in fields.as_object().unwrap() {
                assert_eq!(
                    &placements[user][name][field], expected,
                    "{user}'s {name} has another {field} in the harness"
                );
            }
        }
    }
}

/// A carrier dropped from a shared entry is the same revocation it is without a
/// vault, although the entry's key is another one in the file it left.
#[test]
fn a_dropped_carrier_is_reported_as_a_revocation_in_a_vault_too() {
    let mut fixture = Fixture::new();
    let vault = fixture.declare_vault();
    let environment = [("SAFIX_VAULT_ROOT", vault.to_str().unwrap())];
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.seed_shared("fleet-token", SHARED_FILE);
    fixture.encrypt_to_vault(
        SHARED_FILE,
        &[&alice, &bob],
        "wifi-psk: CANARY-shared\nfleet-token: CANARY-fleet\n",
    );

    // alice alone is left, so her own file is where the entry now belongs.
    fixture.unshare_from("fleet-token", "alice", ALICE_FILE);
    fixture.encrypt_to_vault(ALICE_FILE, &[&alice], "api-token: CANARY-alice\n");

    let report = fixture.run_env(&["check"], None, &environment);
    assert_eq!(report.code, Some(1), "{}", report.combined());
    report.says("This is a revocation.");
    report.says(&format!(
        "{} still holds a value under '{}'",
        vault_file(SHARED_FILE),
        vault_key(SHARED_FILE, "fleet-token")
    ));
    assert!(
        report
            .stderr
            .lines()
            .any(|line| line.trim() == "- bob" || line.trim() == "  - bob"),
        "check does not name bob as the reader outside the audience:\n{}",
        report.stderr
    );
}

/// A vault's commit messages name no entry and no person: the vault's host
/// reads them beside the opaque names.
#[test]
fn a_commit_in_a_vault_names_nothing_it_wrote() {
    let mut fixture = Fixture::new();
    let vault = fixture.declare_vault();
    let environment = [("SAFIX_VAULT_ROOT", vault.to_str().unwrap())];
    fixture
        .run_env(
            &["set", "alice", "api-token"],
            Some("CANARY-committed"),
            &environment,
        )
        .expect_success("setting a value in a vault");
    assert_eq!(
        fixture.vault_git(&["log", "--format=%B"]).trim(),
        "chore(safix): update the vault"
    );
}
