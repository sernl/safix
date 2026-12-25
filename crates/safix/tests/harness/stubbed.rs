//! One safix entry mapped into a store target whose tool is a stand-in from
//! `tests/support/`, and what that stand-in recorded.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::{ALICE_FILE, Fixture, Run, borrowed, store_stub};

/// The variable naming each target's tool, which [`super::refuse_a_real_tool`]
/// requires of a run reaching the target.
pub const VARIABLES: [(&str, &str); 6] = [
    ("gopass", "SAFIX_GOPASS"),
    ("passage", "SAFIX_PASSAGE"),
    ("ejson", "SAFIX_EJSON"),
    ("kubernetes", "SAFIX_KUBECTL"),
    ("macos-keychain", "SAFIX_SECURITY"),
    ("setec", "SAFIX_SETEC"),
];

/// The variable naming one target's tool.
pub fn variable(target: &str) -> &'static str {
    VARIABLES
        .iter()
        .find(|(word, _)| *word == target)
        .map_or_else(
            || panic!("no tool is recorded for {target}"),
            |(_, name)| name,
        )
}

pub struct Stubbed {
    pub fixture: Fixture,
    pub target: &'static str,
    pub env: Vec<(String, String)>,
}

impl Stubbed {
    /// The entry `token` of alice, mapped as `web` onto `side`.
    pub fn new(target: &'static str, stub: &str, mode: &str, side: &Value) -> Self {
        let mut fixture = Fixture::new();
        fixture.seed_output("token", ALICE_FILE);
        fixture.seed_store_mapping(target, "web", mode, ("alice", "token"), side, &json!({}));
        let spool = fixture.scratch_dir("stub-spool");
        let env = vec![
            (variable(target).to_owned(), store_stub(stub)),
            (
                "SAFIX_STORE_STUB_SPOOL".to_owned(),
                spool.to_string_lossy().into_owned(),
            ),
        ];
        Self {
            fixture,
            target,
            env,
        }
    }

    pub fn spool(&self, name: &str) -> PathBuf {
        self.fixture.work.join("stub-spool").join(name)
    }

    pub fn switch(&self, name: &str, contents: &str) {
        std::fs::write(self.spool(name), contents).unwrap();
    }

    pub fn recorded(&self, name: &str) -> String {
        std::fs::read_to_string(self.spool(name)).unwrap_or_default()
    }

    /// Hold a value in the entry, and forbid it in every argument vector and
    /// environment the stand-in sees from here on.
    pub fn safix_holds(&self, value: &str) {
        self.fixture
            .run_with(&["set", "alice", "token"], value)
            .expect_success("seeding the safix side");
        self.switch("forbidden", value);
    }

    pub fn held(&self) -> String {
        self.fixture.exact_value(ALICE_FILE, "token")
    }

    pub fn sync(&self) -> Run {
        self.fixture
            .run_sync(&["sync", self.target], "", &borrowed(&self.env))
    }

    pub fn audit(&self) -> Run {
        self.fixture
            .run_sync(&["audit", self.target], "", &borrowed(&self.env))
    }
}
