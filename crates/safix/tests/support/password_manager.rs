//! Separate fixture for each direction, separate client process for a person's edit.
use crate::{cases, harness};
use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};
use std::process::Command;

struct Client {
    env: Vec<(String, String)>,
    title: String,
    vault: String,
}

impl Client {
    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = harness::confined(&self.env[0].1);
        command.args(arguments).envs(harness::borrowed(&self.env));
        command
    }

    fn get(&self, arguments: &[&str]) -> Value {
        let out = self.command(arguments).output().unwrap();
        assert!(out.status.success(), "could not read the test item");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn change_bw(&self, text: &str) {
        let listed = self.get(&["--nointeraction", "list", "items", "--search", &self.title]);
        let mut matching = listed
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["name"] == self.title);
        let mut item = matching.next().cloned().unwrap_or_else(|| {
            json!({
                "type": 1, "name": self.title, "login": {"uris": []}, "fields": []
            })
        });
        assert!(matching.next().is_none());
        item["login"]["password"] = json!(text);
        self.write_bw(&item);
    }

    fn write_bw(&self, item: &Value) {
        let mut writer = match item["id"].as_str() {
            Some(id) => self.command(&["--nointeraction", "edit", "item", id]),
            None => self.command(&["--nointeraction", "create", "item"]),
        };
        let encoded = cases::pipe(
            &mut harness::confined("base64"),
            &serde_json::to_vec(item).unwrap(),
        );
        assert!(encoded.status.success());
        let mut bytes = encoded.stdout;
        bytes.retain(|b| !b.is_ascii_whitespace());
        assert!(cases::pipe(&mut writer, &bytes).status.success());
    }

    fn change_op(&self, text: &str) {
        let listed = self.get(&["item", "list", "--vault", &self.vault, "--format", "json"]);
        let found = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["title"] == self.title);
        let (mut writer, mut item) = if let Some(row) = found {
            let id = row["id"].as_str().unwrap();
            (
                self.command(&["item", "edit", id, "--vault", &self.vault]),
                self.get(&[
                    "item",
                    "get",
                    id,
                    "--vault",
                    &self.vault,
                    "--format",
                    "json",
                    "--reveal",
                ]),
            )
        } else {
            (
                self.command(&[
                    "item",
                    "create",
                    "--title",
                    &self.title,
                    "--vault",
                    &self.vault,
                    "-",
                ]),
                json!({"title": self.title, "category": "LOGIN", "fields": [{
                    "id":"password", "purpose":"PASSWORD", "type":"CONCEALED", "label":"password"
                }]}),
            )
        };
        let fields = item["fields"].as_array_mut().unwrap();
        let password = fields
            .iter_mut()
            .find(|field| field["purpose"] == "PASSWORD")
            .unwrap();
        password["value"] = json!(text);
        assert!(
            cases::pipe(&mut writer, &serde_json::to_vec(&item).unwrap())
                .status
                .success()
        );
    }

    fn relocate_fixture(&self, fixture: &Fixture, bw: bool, moved: bool) {
        let renamed = format!("{}-renamed", self.title);
        if bw {
            let held = fixture.bitwarden_holds(&self.title).unwrap();
            let mut item: Value = serde_json::from_str(&held).unwrap();
            if moved {
                item["folderId"] = json!("other-id");
            } else {
                item["name"] = json!(renamed);
            }
            self.write_bw(&item);
        } else {
            let held = fixture.onepassword_holds(&self.vault, &self.title).unwrap();
            let mut item: Value = serde_json::from_str(&held).unwrap();
            let (vault, title) = if moved {
                ("Other", &self.title)
            } else {
                (self.vault.as_str(), &renamed)
            };
            item["title"] = json!(title);
            fixture.onepassword_seed_item(vault, title, &item);
            std::fs::remove_file(fixture.onepassword_path(&self.vault, &self.title)).unwrap();
        }
    }
}

fn isolated(target: &str) -> Vec<(String, String)> {
    let names = if target == "bitwarden" {
        ["SAFIX_BW", "BW_SESSION", "BITWARDENCLI_APPDATA_DIR"]
    } else {
        ["SAFIX_OP", "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONFIG_DIR"]
    };
    let mut env = names
        .map(|key| (key.to_owned(), std::env::var(key).unwrap()))
        .to_vec();
    assert!(env[2].1.starts_with("/dev/shm/safix-"));
    env.push(("SAFIX_ERROR_FORMAT".into(), "graphical".into()));
    if let Ok(ca) = std::env::var("NODE_EXTRA_CA_CERTS") {
        env.push(("NODE_EXTRA_CA_CERTS".to_owned(), ca));
    }
    env
}

fn passkey(prefix: &str) {
    let client = Client {
        env: isolated("bitwarden"),
        title: format!("{prefix}-passkey"),
        vault: String::new(),
    };
    let mut fixture = Fixture::new();
    fixture.seed_output("token", ALICE_FILE);
    fixture.seed_bitwarden_mapping(
        "token",
        "safix-to-bitwarden",
        ("alice", "token"),
        None,
        &client.title,
        json!({}),
    );
    let mut credentials = json!([{
        "credentialId": "72a15c82-5915-4a90-8cb4-c22eeeadfe90", "keyType": "public-key",
        "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": "fixture",
        "rpId": "example.invalid", "userHandle": "YWxpY2U", "userName": "alice",
        "counter": "0", "rpName": "Fixture", "userDisplayName": "alice",
        "discoverable": "true", "creationDate": "2026-01-01T00:00:00.000Z"
    }]);
    client.write_bw(&json!({
        "name": client.title, "type": 1,
        "login": {"password": "matrix-canary-original", "uris": [], "fido2Credentials": credentials}
    }));
    let read = || {
        assert!(
            client
                .command(&["--nointeraction", "sync"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let matches = client.get(&[
            "--nointeraction",
            "list",
            "items",
            "--search",
            &client.title,
        ]);
        assert_eq!(matches.as_array().unwrap().len(), 1);
        client.get(&[
            "--nointeraction",
            "get",
            "item",
            matches[0]["id"].as_str().unwrap(),
        ])
    };
    let before = read();
    assert!(before["login"]["fido2Credentials"].eq(&credentials));
    let set = |text| {
        fixture
            .run_with(&["set", "alice", "token"], text)
            .expect_success("set");
    };
    let sync = || {
        let mut cmd = fixture.command(&["sync", "bitwarden"]);
        cmd.envs(harness::borrowed(&client.env));
        cmd
    };
    set("matrix-canary-changed");
    assert!(sync().output().unwrap().status.success());
    let after = read();
    assert!(after["login"]["password"].eq("matrix-canary-changed"));
    assert!(after["login"]["fido2Credentials"].eq(&credentials));
    set("matrix-canary-stale");
    let raced = sync()
        .env("SAFIX_BW", std::env::var_os("SAFIX_TEST_BW_RACE").unwrap())
        .env("CLIENT", &client.env[0].1)
        .env("MARK", fixture.scratch("read"))
        .env("ITEM", before["id"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(!raced.status.success());
    let final_item = read();
    credentials[0]["counter"] = json!("1");
    assert!(final_item["login"]["password"].eq("matrix-canary-changed"));
    assert!(final_item["login"]["fido2Credentials"].eq(&credentials));
}

pub fn matrix(target: &'static str, live: bool) {
    assert!(!live || cases::enabled());
    let prefix = if live {
        let run = std::env::var("SAFIX_TEST_MANAGER_RUN").unwrap();
        assert!(run.starts_with("safix-") && run.len() > 12);
        run
    } else {
        "isolated".to_owned()
    };
    let vault = if live && target == "1password" {
        std::env::var("SAFIX_TEST_VAULT").unwrap()
    } else {
        "SafixTest".to_owned()
    };
    if live && target == "bitwarden" {
        let result = std::panic::catch_unwind(|| passkey(&prefix));
        let state = if result.is_ok() { "pass" } else { "FAIL" };
        println!("\nSTORE\tbitwarden\tpasskey\tlinux\t{state}");
        assert!(result.is_ok(), "Bitwarden passkey contract failed");
    }
    cases::modes(target, |mode| {
        let mut fixture = Fixture::new();
        fixture.seed_output("token", ALICE_FILE);
        let title = format!("{prefix}-{mode}");
        let bw = target == "bitwarden";
        let entry = ("alice", "token");
        if bw {
            fixture.seed_bitwarden_mapping("token", mode, entry, None, &title, json!({}));
        } else {
            fixture.seed_onepassword_mapping("token", mode, entry, &vault, &title, json!({}));
        }
        let env = if live {
            isolated(target)
        } else if bw {
            fixture.bitwarden_env()
        } else {
            fixture.onepassword_env()
        };
        let client = Client {
            env,
            title,
            vault: vault.clone(),
        };
        let cases = cases::Cases {
            fixture: &fixture,
            target,
            env: &client.env,
            feed: "",
            other: &|text| {
                if bw {
                    client.change_bw(text);
                } else {
                    client.change_op(text);
                }
            },
        };
        if live {
            cases.mode(mode);
        } else {
            cases.at_address(
                mode,
                |moved| client.relocate_fixture(&fixture, bw, moved),
                None,
            );
        }
        if !bw && !live {
            let calls = fixture.onepassword_recorded("argv");
            for verb in [
                "whoami",
                "item get item-id-",
                "vault list",
                "item list",
                "item get",
                "item create",
                "item edit",
            ] {
                let count = calls.iter().filter(|call| call.starts_with(verb)).count();
                if verb == "item get" {
                    let by_id = calls
                        .iter()
                        .filter(|call| call.starts_with("item get item-id-"))
                        .count();
                    let by_title = count.checked_sub(by_id).unwrap();
                    println!("OP_CALLS item get by title: {by_title}");
                }
                println!("OP_CALLS {verb}: {count}");
            }
        }
    });
}
