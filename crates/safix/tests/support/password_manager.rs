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
        let mut writer = match item["id"].as_str() {
            Some(id) => self.command(&["--nointeraction", "edit", "item", id]),
            None => self.command(&["--nointeraction", "create", "item"]),
        };
        let encoded = cases::pipe(
            &mut harness::confined("base64"),
            &serde_json::to_vec(&item).unwrap(),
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
            .any(|i| i["title"] == self.title);
        let (mut writer, mut item) = if found {
            (
                self.command(&["item", "edit", &self.title, "--vault", &self.vault]),
                self.get(&[
                    "item",
                    "get",
                    &self.title,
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
    if let Ok(ca) = std::env::var("NODE_EXTRA_CA_CERTS") {
        env.push(("NODE_EXTRA_CA_CERTS".to_owned(), ca));
    }
    env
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
        cases::Cases {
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
        }
        .mode(mode);
    });
}
