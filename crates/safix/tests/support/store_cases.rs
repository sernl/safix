//! Shared checks for the nine supported clients. Every observation is made in a
//! new process: an adapter's cache cannot vouch for its own writes.
use crate::harness::{self, ALICE_FILE, Fixture, Run};
use std::fs;
use std::io::Write as _;
use std::process::{Command, Output, Stdio};

pub fn enabled() -> bool {
    std::env::var_os("SAFIX_TEST_STORE_MATRIX").is_some()
}

pub fn packaged() -> bool {
    std::env::var_os("SAFIX_TEST_PACKAGED_STORES").is_some()
}

pub fn pipe(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

const FIRST: &str = "matrix-canary-first";
const OTHER: &str = "matrix-canary-other";
const LAST: &str = "matrix-canary-last";

pub struct Cases<'a> {
    pub fixture: &'a Fixture,
    pub target: &'static str,
    pub env: &'a [(String, String)],
    pub feed: &'a str,
    pub other: &'a (dyn Fn(&str) + Sync),
}

impl Cases<'_> {
    fn client(&self) -> (&'static str, &'static str, &'static str) {
        match self.target {
            "keepassxc" => ("SAFIX_KEEPASSXC_CLI", "keepassxc-cli", "edit"),
            "pass" => ("SAFIX_PASS", "pass", "insert"),
            "gopass" => ("SAFIX_GOPASS", "gopass", "insert"),
            "passage" => ("SAFIX_PASSAGE", "passage", "insert"),
            "secret-service" => ("SAFIX_SECRET_TOOL", "secret-tool", "store"),
            "openbao" => ("SAFIX_OPENBAO", "bao", "patch"),
            "sops-file" => ("SAFIX_SOPS", "sops", "set"),
            "age-dotenv" => ("SAFIX_AGE", "age", "--encrypt"),
            "ejson" => ("SAFIX_EJSON", "ejson", "decrypt"),
            "bitwarden" => ("SAFIX_BW", "bw", "edit"),
            "1password" => ("SAFIX_OP", "op", "edit"),
            _ => unreachable!(),
        }
    }

    fn run(&self, verb: &str, fault: &str) -> Run {
        let (variable, tool, operation) = self.client();
        let mark = self.fixture.scratch("boundary");
        let _ = fs::remove_file(&mark);
        let tool_path = if fault == "missing" {
            "/missing/client"
        } else {
            harness::shim()
        };
        let mut env = harness::borrowed(self.env);
        let tool = if matches!(tool, "bw" | "op") {
            let path = env.iter().find(|(key, _)| *key == variable).unwrap().1;
            assert!(std::path::Path::new(path).is_absolute());
            path
        } else {
            tool
        };
        env.retain(|(name, _)| *name != variable);
        env.extend([
            (variable, tool_path),
            ("SAFIX_SHIM_ROLE", "store"),
            ("SAFIX_SHIM_TARGET", tool),
            ("SAFIX_SHIM_HOLD", operation),
            ("SAFIX_SHIM_STARTED", mark.to_str().unwrap()),
            ("SAFIX_SHIM_FAULT", fault),
        ]);
        let args: &[&str] = if verb == "preview" {
            &["sync", self.target, "--dry-run", "--json"]
        } else {
            &[verb, self.target]
        };
        let run = if self.target == "keepassxc" && fault == "silent" {
            self.fixture.run_redirected(args, self.feed, &env)
        } else if self.target == "keepassxc" {
            self.fixture.run_sync(args, self.feed, &env)
        } else if self.target == "secret-service" {
            self.fixture.run_env(args, None, &env)
        } else {
            let out = self.fixture.command(args).envs(env).output().unwrap();
            Run {
                code: out.status.code(),
                stdout: out.stdout,
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
        };
        assert!(!mark.with_extension("leak").exists());
        assert!(!run.combined().contains("matrix-canary-"));
        run
    }

    fn set(&self, text: &str) {
        self.fixture
            .run_with(&["set", "alice", "token"], text)
            .expect_success("set");
    }

    fn sync(&self, word: &str) {
        self.run("sync", "").expect_success("sync").says(word);
    }

    fn row(&self, case: &str, result: &str) {
        let provider = self
            .env
            .iter()
            .find(|(key, _)| key == "SAFIX_TEST_PROVIDER");
        let prefix = provider.map_or_else(String::new, |(_, name)| format!("{name}/"));
        self::result(self.target, &format!("{prefix}{case}"), result);
    }

    fn check(&self, case: &str, test: impl FnOnce()) -> bool {
        self.observe(case, || {
            test();
            "pass"
        })
    }

    fn observe(&self, case: &str, test: impl FnOnce() -> &'static str) -> bool {
        eprintln!("checking {} {case}", self.target);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test));
        let ok = outcome.is_ok();
        self.row(case, outcome.unwrap_or("FAIL"));
        ok
    }

    pub fn mode(&self, mode: &str) {
        let pull = mode.ends_with("-to-safix");
        let pushing = mode.starts_with("safix-to-");
        let mut ok = self.check(&format!("{mode}/absent"), || {
            let run = self.run("sync", "");
            if mode == "two-way" {
                run.expect_success("both absent").says("unchanged");
            } else {
                run.expect_refusal("absent source");
            }
        });
        ok &= self.check(&format!("{mode}/create"), || {
            if pull {
                (self.other)(FIRST);
            } else {
                self.set(FIRST);
            }
            let head = self.fixture.head();
            let plan = self.run("preview", "").expect_success("preview");
            let doc: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
            assert_eq!(doc["dry_run"], true);
            assert_eq!(self.fixture.head(), head);
            assert!(self.target == "ejson" || !self.fixture.scratch("boundary").exists());
            self.sync(if pull { "pulled" } else { "updated" });
            assert!(self.fixture.exact_value(ALICE_FILE, "token").eq(FIRST));
            self.run("audit", "").expect_success("agreed bytes");
        });
        ok &= self.check(&format!("{mode}/unchanged"), || {
            let before = self.fixture.head();
            self.sync("unchanged");
            assert_eq!(self.fixture.head(), before);
            assert!(self.target == "ejson" || !self.fixture.scratch("boundary").exists());
        });
        ok &= self.check(&format!("{mode}/change"), || {
            if pull {
                (self.other)(OTHER);
            } else {
                self.set(OTHER);
            }
            if mode == "backup" {
                self.run("sync", "")
                    .expect_refusal("populated backup")
                    .says("conflict");
            } else {
                self.sync(if pull { "pulled" } else { "updated" });
                self.run("audit", "").expect_success("updated bytes");
            }
        });
        ok &= self.check(&format!("{mode}/both-changed"), || {
            (self.other)(FIRST);
            self.set(LAST);
            if pull || pushing {
                self.sync(if pull { "pulled" } else { "updated" });
                self.run("audit", "")
                    .expect_success("authoritative side won");
            } else {
                self.run("preview", "")
                    .expect_refusal("diverged plan")
                    .says("conflict");
                self.run("sync", "")
                    .expect_refusal("diverged")
                    .says("conflict");
                assert!(self.fixture.exact_value(ALICE_FILE, "token").eq(LAST));
            }
        });
        if pushing || self.target == "ejson" {
            ok &= self.probe();
        }
        assert!(ok, "store contract failed for {mode}");
    }

    pub fn at_address(&self, mode: &str, relocate: impl Fn(bool), duplicate: Option<&dyn Fn()>) {
        self.mode(mode);
        if packaged() {
            return;
        }
        if !mode.ends_with("-to-safix") {
            return;
        }
        let mut ok = true;
        for (case, moved) in [("renamed", false), ("moved", true)] {
            ok &= self.check(case, || {
                (self.other)(FIRST);
                self.run("sync", "").expect_success("source exists");
                relocate(moved);
                self.refuses_changed_address();
            });
        }
        if let Some(make_twins) = duplicate {
            ok &= self.check("duplicate", || {
                make_twins();
                self.refuses_changed_address();
            });
        }
        assert!(ok, "changed address contract failed");
    }

    fn refuses_changed_address(&self) {
        let head = self.fixture.head();
        self.run("sync", "")
            .expect_refusal("source missing or ambiguous");
        assert_eq!(self.fixture.head(), head);
        assert!(self.fixture.exact_value(ALICE_FILE, "token").eq(FIRST));
    }

    fn competing_write(&self) {
        self.set("matrix-canary-ours");
        let mark = self.fixture.scratch("boundary");
        std::thread::scope(|scope| {
            let command = scope.spawn(|| self.run("sync", "race"));
            let start = std::time::Instant::now();
            while !mark.with_extension("read").exists() {
                assert!(
                    !command.is_finished() && start.elapsed().as_secs() < 30,
                    "no read barrier"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            (self.other)(OTHER);
            fs::write(mark.with_extension("continue"), []).unwrap();
            command.join().unwrap().expect_refusal("contested write");
        });
        self.set(OTHER);
        self.run("audit", "").expect_success("competing write kept");
    }

    fn byte_value(&self, body: &str) -> &'static str {
        let yaml = format!("token:\n  __safix_bytes_v1: {body}\n");
        let encrypted = pipe(
            harness::confined("sops").args([
                "--config",
                "/dev/null",
                "encrypt",
                "--age",
                &self.fixture.alice,
                "--input-type",
                "yaml",
                "--output-type",
                "yaml",
                "/dev/stdin",
            ]),
            yaml.as_bytes(),
        );
        assert!(encrypted.status.success());
        fs::write(self.fixture.repo.join(ALICE_FILE), encrypted.stdout).unwrap();
        self.fixture.git(&["add", "--", ALICE_FILE]);
        self.fixture
            .git(&["commit", "-q", "-m", "fixture: encrypted byte value"]);
        let run = self.run("sync", "");
        if run.succeeded() {
            self.run("audit", "").expect_success("exact bytes");
            "exact"
        } else {
            assert!(
                !self.fixture.scratch("boundary").exists(),
                "refused too late"
            );
            "refused before write"
        }
    }

    fn probe(&self) -> bool {
        let reading = self.target == "ejson";
        let mut ok = self.check("missing-client", || {
            self.run("sync", "missing").expect_refusal("missing client");
        });
        if !packaged() && !matches!(self.target, "1password" | "bitwarden") {
            ok &= self.check("client/silent", || {
                let next = "matrix-canary-stalled";
                if reading {
                    (self.other)(next);
                } else {
                    self.set(next);
                }
                let staged = matches!(self.target, "sops-file" | "age-dotenv" | "ejson");
                let start = std::time::Instant::now();
                let run = self.run("sync", "silent");
                run.expect_refusal("accepted without a reply")
                    .says(if staged {
                        "did not answer within"
                    } else {
                        "may have been written"
                    });
                assert!(start.elapsed().as_secs() < 45, "unbounded client wait");
                if staged {
                    self.run("audit", "").expect_refusal("not published");
                    self.run("sync", "").expect_success("retry");
                }
                self.sync("unchanged");
            });
        }
        for (name, text) in [
            ("non-ascii", "matrix-canary-ā雪"),
            ("long", &"matrix-canary-length".repeat(4096)),
            ("multiline", "matrix-canary-first\nsecond"),
            ("trailing-lf", "matrix-canary-line\n"),
            ("field-like", "matrix-canary-value\nlogin: alice"),
            ("nul", "matrix-canary-nul\0suffix"),
        ] {
            ok &= self.observe(name, || {
                if reading {
                    (self.other)(text);
                } else {
                    self.set(text);
                }
                let run = self.run("sync", "");
                if run.succeeded() {
                    self.run("audit", "").expect_success("exact bytes");
                    if reading {
                        assert!(self.fixture.exact_value(ALICE_FILE, "token").eq(text));
                    }
                    "exact"
                } else {
                    assert!(
                        !reading && !self.fixture.scratch("boundary").exists(),
                        "refused too late"
                    );
                    assert!(!matches!(name, "non-ascii"));
                    "refused before write"
                }
            });
        }
        if reading {
            ok &= self.observe("empty", || {
                (self.other)("");
                let head = self.fixture.head();
                self.run("sync", "").expect_refusal("empty import");
                assert_eq!(self.fixture.head(), head);
                "refused before write"
            });
        } else {
            for (name, body) in [("empty", "[]"), ("binary", "[255,0,65]")] {
                ok &= self.observe(name, || self.byte_value(body));
            }
        }
        if packaged() {
            return ok;
        }
        for fault in ["before", "during", "after", "readonly", "full", "lost"] {
            ok &= self.check(&format!("client/{fault}"), || {
                let next = format!("matrix-canary-{fault}");
                if reading {
                    (self.other)(&next);
                } else {
                    self.set(&next);
                }
                let run = self.run("sync", fault);
                let mark = fs::read_to_string(self.fixture.scratch("boundary")).unwrap();
                assert!(fault != "after" || mark == "accepted");
                run.expect_refusal("injected failure");
                self.run("sync", "").expect_success("retry");
                self.run("audit", "").expect_success("retry agrees");
            });
        }
        if !matches!(self.target, "ejson" | "1password" | "bitwarden") {
            ok &= self.check("competing-write", || self.competing_write());
        }
        ok &= self.check("private-channels", || {
            assert!(self.fixture.holds_anywhere("matrix-canary-").is_none());
            assert_eq!(self.fixture.scratch_files(), [] as [std::path::PathBuf; 0]);
            assert!(!self.fixture.scratch("boundary.leak").exists());
        });
        ok
    }
}

pub fn modes(target: &str, mut run: impl FnMut(&str)) {
    let mut passed = true;
    for mode in [
        format!("safix-to-{target}"),
        format!("{target}-to-safix"),
        "backup".into(),
        "two-way".into(),
    ] {
        if target != "ejson" || mode == "ejson-to-safix" {
            eprintln!("starting {target} {mode}");
            passed &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mode))).is_ok();
        }
    }
    assert!(passed, "{target} failed");
}

pub fn result(target: &str, case: &str, result: &str) {
    println!(
        "\nSTORE\t{target}\t{case}\t{}-{}\t{result}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
}
