//! Offline preparation must not grant the sender access to any secret value.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod harness;

use std::fs;
use std::process::Command;

use harness::Fixture;

#[test]
fn an_offline_bundle_contains_only_the_selected_machine_documents() {
    let fixture = Fixture::with_classic_identities();
    let text = format!(
        r#"[project]
name = "delivery"
revision = "1.0"

[users.alice]
recipient = "{}"

[machines.web]
recipient = "{}"
templates.env = {{ content = "TOKEN=<safix:token>" }}

[profiles.default]
TOKEN = {{ held_by = "alice", shared_with = ["web"] }}
LOCAL = {{ held_by = "alice" }}
"#,
        fixture.alice, fixture.bob
    );
    fs::write(fixture.repo.join("safix.toml"), text).unwrap();
    fixture.git(&["add", "safix.toml"]);
    fixture.git(&["commit", "-qm", "declare web"]);
    let env = [("SAFIX_NIX", "/no/nix")];
    fixture
        .run_env(&["fix", "--yes"], None, &env)
        .expect_success("resolve the policy");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "--allow-empty", "-qm", "policy"]);
    let canary = "only-in-the-runtime-store";
    fixture
        .run_env(&["set", "alice", "token"], Some(canary), &env)
        .expect_success("write shared token");
    fixture
        .run_env(&["set", "alice", "local"], Some("not-for-web"), &env)
        .expect_success("write unrelated token");
    let out = fixture.work.join("offline");
    let build = || {
        Command::new(harness::safix())
            .current_dir(&fixture.repo)
            .env("HOME", &fixture.work)
            .env("SAFIX_AGE_KEY_FILE", fixture.work.join("absent"))
            .env("SAFIX_NIX", "/no/nix")
            .args(["bundle", "web", "--output"])
            .arg(&out)
            .output()
            .unwrap()
    };
    let result = build();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(manifest["secrets"][0]["name"], "token");
    assert_eq!(manifest["templates"][0]["content"], "TOKEN=<safix:token>");
    let mut files = 0;
    for entry in fs::read_dir(&out).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes
                .windows(canary.len())
                .any(|part| part == canary.as_bytes())
        );
        files += 1;
    }
    assert_eq!(files, 3);
    assert!(
        !build().status.success(),
        "cannot replace an existing bundle"
    );
}
