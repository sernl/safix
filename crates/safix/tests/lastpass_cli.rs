//! The lastpass target, driven through safix against the stubbed `lpass`.
//!
//! `tests/support/lpass-stub.rs` answers the invocations `lastpass-cli` 1.6.2's
//! source documents, records every argument vector, environment and standard
//! input it was handed, and refuses outright when a fixture value appears in an
//! argument vector or its environment, or when a verb that deletes, moves or
//! logs in is run. `tests/lastpass_mock.rs` holds those answers to the real
//! client. What this suite adds is the claim about safix: which invocations a
//! run makes, in which order, with what on standard input, and what it refuses.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// A lastpass mapping of alice's `name` onto the account `address`.
fn map(fixture: &mut Fixture, id: &str, mode: &str, name: &str, address: &str, fields: &Value) {
    fixture.seed_store_mapping(
        "lastpass",
        id,
        mode,
        ("alice", name),
        &json!({ "name": address }),
        fields,
    );
}

/// The password the stub holds for one full name.
fn password(fixture: &Fixture, fullname: &str) -> Option<String> {
    fixture
        .lastpass_account(fullname)
        .and_then(|account| account["password"].as_str().map(str::to_owned))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// No invocation the stub refused as one safix must never make.
fn nothing_deleted(fixture: &Fixture) {
    let exits = fixture.lastpass_recorded("exit");
    assert!(
        !exits.lines().any(|line| line.starts_with("forbidden-")),
        "safix ran a verb that deletes, moves or logs in:\n{exits}"
    );
    let argv = fixture.lastpass_recorded("argv");
    for line in argv.lines() {
        let verb = line.split_whitespace().next().unwrap_or("");
        assert!(
            ["sync", "show", "edit", "ls"].contains(&verb),
            "safix ran `lpass {line}`"
        );
    }
}

#[test]
fn each_mode_converges_exactly_as_its_name_says() {
    let mut fixture = Fixture::new();
    for name in ["push-me", "pull-me", "both-ways", "back-me-up"] {
        fixture.seed_output(name, ALICE_FILE);
    }
    map(
        &mut fixture,
        "push",
        "safix-to-lastpass",
        "push-me",
        "safix/pushed",
        &json!({
            "username": "alice@example.com",
            "url": "https://grafana.example.invalid",
            "notes": "minted by safix",
        }),
    );
    map(
        &mut fixture,
        "pull",
        "lastpass-to-safix",
        "pull-me",
        "safix/pulled",
        &json!({}),
    );
    map(
        &mut fixture,
        "both",
        "two-way",
        "both-ways",
        "safix/both",
        &json!({}),
    );
    map(
        &mut fixture,
        "copy",
        "backup",
        "back-me-up",
        "safix/copied",
        &json!({}),
    );
    let extra = fixture.lastpass_env();
    let extra = borrowed(&extra);

    for name in ["push-me", "both-ways", "back-me-up"] {
        fixture
            .run_with(&["set", "alice", name], &format!("safix-{name}"))
            .expect_success("seeding the safix side");
    }
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-before-the-pull")
        .expect_success("seeding the entry a pull overwrites");
    fixture.lastpass_has("4001", "safix/pulled", "vault-pulled");
    fixture.lastpass_has("4002", "safix/copied", "vault-keeps-this");

    let run = fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_refusal("a backup over a differing value reports a divergence");
    run.says("push  alice.push-me -> safix/pushed  safix-to-lastpass  updated");
    run.says("pull  safix/pulled -> alice.pull-me  lastpass-to-safix  pulled");
    run.says("both  alice.both-ways -> safix/both  two-way  updated");

    assert_eq!(
        password(&fixture, "safix/pushed").as_deref(),
        Some("safix-push-me")
    );
    let pushed = fixture.lastpass_account("safix/pushed").unwrap();
    assert_eq!(pushed["username"], json!("alice@example.com"));
    assert_eq!(pushed["url"], json!("https://grafana.example.invalid"));
    assert_eq!(pushed["note"], json!("minted by safix"));
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "vault-pulled");
    assert_eq!(
        password(&fixture, "safix/both").as_deref(),
        Some("safix-both-ways")
    );
    assert_eq!(
        password(&fixture, "safix/copied").as_deref(),
        Some("vault-keeps-this"),
        "backup overwrote a value the vault already held"
    );

    // The two-way mapping, and only it, recorded its agreement beside the
    // account: a digest under a format tag, never the value.
    let memory = password(&fixture, "safix/both.safix-sync-state")
        .expect("a two-way mapping recorded no agreement");
    assert!(
        memory.starts_with("safix-sync-v2 "),
        "untagged memory: {memory}"
    );
    assert!(
        !memory.contains("safix-both-ways"),
        "the memory holds the value"
    );
    assert!(
        fixture
            .lastpass_account("safix/pushed.safix-sync-state")
            .is_none()
    );
    assert!(
        fixture
            .lastpass_account("safix/copied.safix-sync-state")
            .is_none()
    );

    // The order is the session check, the refresh, then the reads, and every
    // written account is followed by the `sync` that sends it.
    let argv = fixture.lastpass_recorded("argv");
    let lines: Vec<&str> = argv.lines().collect();
    assert!(lines[0].starts_with("sync"));
    assert!(lines[1].starts_with("ls --sync=now"));
    let last_of = |verb: &str| lines.iter().rposition(|line| line.starts_with(verb));
    assert!(
        last_of("edit").is_some() && last_of("edit") < last_of("sync "),
        "the last write was not sent:\n{argv}"
    );
    nothing_deleted(&fixture);

    // A second run over converged mappings writes nothing.
    let before = fixture.lastpass_recorded("mutations");
    fixture
        .run_env(&["sync", "lastpass", "push", "pull", "both"], None, &extra)
        .expect_success("a second run straight after the first");
    assert_eq!(fixture.lastpass_recorded("mutations"), before);
}

#[test]
fn no_value_and_no_field_ever_travels_an_argument_vector_or_the_environment() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    fixture.seed_output("grafana-note", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "two-way",
        "push-me",
        "safix/pushed",
        &json!({
            "username": "SAFIX-USER-FIELD",
            "url": "https://SAFIX-URL-FIELD.invalid",
            "notes": { "entry": "grafana-note" },
        }),
    );
    fixture
        .run_with(&["set", "alice", "grafana-note"], "SOURCED-NOTE-VALUE")
        .expect_success("seeding the entry a field is sourced from");
    fixture
        .run_with(&["set", "alice", "push-me"], "SECRET-VALUE\nSECOND-LINE")
        .expect_success("seeding a multi-line safix side");

    let carried = [
        "SECRET-VALUE",
        "SECOND-LINE",
        "SOURCED-NOTE-VALUE",
        "SAFIX-USER-FIELD",
        "SAFIX-URL-FIELD",
    ];
    let mut extra = fixture.lastpass_env();
    extra.push(("SAFIX_LPASS_STUB_FORBIDDEN".to_owned(), carried.join(",")));
    let extra = borrowed(&extra);
    fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_success("a two-way mapping declaring three fields, one sourced");

    let exits = fixture.lastpass_recorded("exit");
    assert!(
        !exits.contains("value-in-argv") && !exits.contains("value-in-environment"),
        "the stub saw a value outside standard input:\n{exits}"
    );
    // Each field on its own call, its bytes and exactly one newline, and the
    // multi-line value whole.
    let stdin = fixture.lastpass_recorded("stdin");
    for bytes in [
        &b"SECRET-VALUE\nSECOND-LINE\n"[..],
        b"SOURCED-NOTE-VALUE\n",
        b"SAFIX-USER-FIELD\n",
        b"https://SAFIX-URL-FIELD.invalid\n",
    ] {
        assert!(
            stdin.lines().any(|line| line == hex(bytes)),
            "{} did not cross standard input alone:\n{stdin}",
            String::from_utf8_lossy(bytes)
        );
    }
    assert_eq!(
        password(&fixture, "safix/pushed").as_deref(),
        Some("SECRET-VALUE\nSECOND-LINE")
    );
    let argv = fixture.lastpass_recorded("argv");
    for word in carried {
        assert!(
            !argv.contains(word),
            "{word} reached an argument vector:\n{argv}"
        );
    }
    let environment = fixture.lastpass_recorded("env");
    assert!(
        environment
            .lines()
            .all(|line| line.split(' ').any(|pair| pair == "LPASS_ASKPASS=false")),
        "an invocation ran without the askpass that answers nothing"
    );
}

#[test]
fn an_address_naming_several_accounts_or_another_full_name_is_refused() {
    let mut fixture = Fixture::new();
    fixture.seed_output("twice", ALICE_FILE);
    fixture.seed_output("short", ALICE_FILE);
    map(
        &mut fixture,
        "twice",
        "safix-to-lastpass",
        "twice",
        "safix/grafana",
        &json!({}),
    );
    map(
        &mut fixture,
        "short",
        "lastpass-to-safix",
        "short",
        "deck",
        &json!({}),
    );
    for name in ["twice", "short"] {
        fixture
            .run_with(&["set", "alice", name], "safix-value")
            .expect_success("seeding the safix side");
    }
    // `lpass show` exits zero when several accounts match, so only the adapter
    // can notice.
    fixture.lastpass_has("5001", "safix/grafana", "first");
    fixture.lastpass_has("5002", "safix/grafana", "second");
    // A bare name matches an account by its short name in another folder.
    fixture.lastpass_has("5003", "team/deck", "not-this-one");
    let extra = fixture.lastpass_env();
    let extra = borrowed(&extra);

    let refused = fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_refusal("two ambiguous addresses");
    refused.says("'safix/grafana' does not name exactly one item");
    refused.says("lpass found several accounts by that name");
    refused.says("'deck' does not name exactly one item");
    refused.says("the one account it matches is 'team/deck'");
    assert!(
        fixture.lastpass_recorded("mutations").is_empty(),
        "an ambiguous address was written"
    );
    assert_eq!(fixture.value(ALICE_FILE, "short"), "safix-value");
    assert_eq!(
        password(&fixture, "team/deck").as_deref(),
        Some("not-this-one")
    );
    nothing_deleted(&fixture);
}

#[test]
fn a_signed_out_client_is_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-lastpass",
        "push-me",
        "safix/pushed",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");

    let mut extra = fixture.lastpass_env();
    extra.push(("SAFIX_LPASS_STUB_SIGNED_OUT".to_owned(), "1".to_owned()));
    let signed_out = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["sync", "lastpass"], &signed_out)
        .expect_refusal("a client whose agent holds no key");
    assert_eq!(refused.refusal_code(), "manager_signed_out");
    refused.says("lpass login <your LastPass email>");
    assert_eq!(
        fixture.lastpass_recorded("argv").lines().count(),
        1,
        "the run reached lpass past the session check, which is `sync`"
    );

    let mut extra = fixture.lastpass_env();
    extra.push(("SAFIX_LPASS_STUB_SYNC_FAILS".to_owned(), "1".to_owned()));
    let stale = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["audit", "lastpass"], &stale)
        .expect_refusal("a refresh that fails");
    assert_eq!(refused.refusal_code(), "manager_refresh_failed");

    let mut extra = fixture.lastpass_env();
    extra.retain(|(name, _)| name != "SAFIX_LPASS");
    let nowhere = fixture.work.join("there-is-no-lpass-here");
    extra.push((
        "SAFIX_LPASS".to_owned(),
        nowhere.to_string_lossy().into_owned(),
    ));
    let absent = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["sync", "lastpass"], &absent)
        .expect_refusal("no lpass at all");
    assert_eq!(refused.refusal_code(), "manager_unavailable");
    refused.says("SAFIX_LPASS=");

    assert!(fixture.lastpass_account("safix/pushed").is_none());
}

#[test]
fn two_way_follows_the_side_that_moved_and_refuses_to_guess_without_its_memory() {
    let mut fixture = Fixture::new();
    fixture.seed_output("both-ways", ALICE_FILE);
    map(
        &mut fixture,
        "both",
        "two-way",
        "both-ways",
        "safix/both",
        &json!({}),
    );
    let extra = fixture.lastpass_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "both-ways"], "first")
        .expect_success("seeding the safix side");
    fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_success("the bootstrap push");

    // The vault moved: safix follows it.
    let id = fixture.lastpass_account("safix/both").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    fixture.lastpass_has(&id, "safix/both", "moved-in-the-vault");
    fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_success("the vault moved")
        .says("both  safix/both -> alice.both-ways  two-way  pulled");
    assert_eq!(fixture.value(ALICE_FILE, "both-ways"), "moved-in-the-vault");

    // The companion removed, and the sides apart: a conflict, nothing written.
    let mut accounts = fixture.lastpass_accounts();
    accounts.retain(|_, account| account["fullname"] != json!("safix/both.safix-sync-state"));
    std::fs::write(
        fixture.lastpass_spool().join("accounts.json"),
        serde_json::to_string(&accounts).unwrap(),
    )
    .unwrap();
    fixture
        .run_with(&["set", "alice", "both-ways"], "moved-in-safix")
        .expect_success("safix moved");
    let before = fixture.lastpass_recorded("mutations");
    fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_refusal("two differing sides and no memory")
        .says("conflict");
    assert_eq!(fixture.lastpass_recorded("mutations"), before);
    assert_eq!(
        password(&fixture, "safix/both").as_deref(),
        Some("moved-in-the-vault")
    );
    assert_eq!(fixture.value(ALICE_FILE, "both-ways"), "moved-in-safix");
    nothing_deleted(&fixture);
}

#[test]
fn the_companion_is_never_read_as_a_value_and_nothing_undeclared_is_removed() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "lastpass-to-safix",
        "pull-me",
        "safix/pulled",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-keeps-this")
        .expect_success("seeding the safix side");
    // Only the companion of the address exists, plus a stray companion and an
    // account somebody made by hand in the same folder.
    fixture.lastpass_has(
        "6001",
        "safix/pulled.safix-sync-state",
        "safix-sync-v1 0000",
    );
    fixture.lastpass_has("6002", "safix/gone.safix-sync-state", "safix-sync-v1 1111");
    fixture.lastpass_has("6003", "safix/by-hand", "a person's own");
    let extra = fixture.lastpass_env();
    let extra = borrowed(&extra);

    let refused = fixture
        .run_env(&["sync", "lastpass"], None, &extra)
        .expect_refusal("a pull whose account is absent");
    refused.says("LastPass holds no item at 'safix/pulled'");
    refused.says("safix/gone.safix-sync-state is safix's own record");
    refused.says("safix/by-hand is in the store and no mapping declares it.");
    refused.silent_about("safix/pulled.safix-sync-state is");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-keeps-this");
    assert_eq!(fixture.lastpass_recorded("mutations"), "");
    assert_eq!(fixture.lastpass_accounts().len(), 3);
    nothing_deleted(&fixture);
}

#[test]
fn audit_compares_without_writing() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-lastpass",
        "push-me",
        "safix/pushed",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");
    fixture.lastpass_has("7001", "safix/pushed", "vault-value");
    let extra = fixture.lastpass_env();
    let extra = borrowed(&extra);

    let run = fixture
        .run_env(&["audit", "lastpass"], None, &extra)
        .expect_refusal("a diverged mapping");
    run.says("diverged");
    run.silent_about("vault-value");
    run.silent_about("safix-value");
    assert_eq!(fixture.lastpass_recorded("mutations"), "");
    assert_eq!(
        password(&fixture, "safix/pushed").as_deref(),
        Some("vault-value")
    );
}

/// `lpass` puts `http://` before a url that names no scheme, so the stored one
/// would never equal the declared one; the refusal comes before the password.
#[test]
fn a_url_without_a_scheme_is_refused_before_any_field_is_written() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-lastpass",
        "push-me",
        "safix/pushed",
        &json!({ "url": "grafana.example.invalid" }),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "SECRET-VALUE")
        .expect_success("seeding the safix side");
    let extra = fixture.lastpass_env();
    let refused = fixture.run_env(&["sync", "lastpass"], None, &borrowed(&extra));
    let said = refused
        .expect_refusal("a url lpass would store changed")
        .shown();
    assert!(said.contains("names no scheme"), "{said}");
    assert!(password(&fixture, "safix/pushed").is_none());
}
