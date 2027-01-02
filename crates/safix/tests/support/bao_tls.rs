//! Test the real client with a private CA. Credentials cross an anonymous
//! pipe or the fixture's private socket, never a command line or a file.
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};

use crate::{cases, harness};
use serde_json::json;

struct Server {
    child: Child,
    socket: PathBuf,
    token: Arc<Mutex<String>>,
    env: Vec<(String, String)>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.token.lock().unwrap().clear();
        let _ = UnixStream::connect(&self.socket);
    }
}

impl Server {
    fn start(f: &mut harness::Fixture, mode: &str) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let home = f.scratch_dir("tls");
        let socket = home.join("token");
        let config = home.join("client.hcl");
        std::fs::write(&config, format!("token_helper = {:?}\n", harness::shim())).unwrap();
        let address = format!("https://127.0.0.1:{port}");
        let child = harness::confined("bao")
            .args(["server", "-dev", "-dev-tls", "-dev-no-store-token"])
            .arg(format!("-dev-tls-cert-dir={}", home.display()))
            .arg(format!("-dev-listen-address=127.0.0.1:{port}"))
            .env("HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            socket: socket.clone(),
            token: Arc::default(),
            env: vec![
                ("HOME".into(), home.display().to_string()),
                ("BAO_ADDR".into(), address.clone()),
                (
                    "BAO_CACERT".into(),
                    home.join("vault-ca.pem").display().to_string(),
                ),
                ("BAO_CONFIG_PATH".into(), config.display().to_string()),
                ("SAFIX_TEST_BAO_SOCKET".into(), socket.display().to_string()),
            ],
        };
        server.serve_token();
        server.run(&["namespace", "create", "alice"], "");
        server.run(
            &[
                "secrets",
                "enable",
                "-namespace=alice",
                "-path=secret",
                "kv-v2",
            ],
            "",
        );
        f.seed_output("token", harness::ALICE_FILE);
        f.store_settings_are(
            "openbao",
            json!({"mount":"secret", "namespace":"alice", "address":address}),
        );
        f.seed_store_mapping(
            "openbao",
            "item",
            mode,
            ("alice", "token"),
            &json!({"name":"apps/db", "key":"password"}),
            &json!({}),
        );
        server
    }

    fn serve_token(&mut self) {
        let mut lines = BufReader::new(self.child.stdout.take().unwrap()).lines();
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Some(token) = line.strip_prefix("Root Token: ") {
                token.trim().clone_into(&mut self.token.lock().unwrap());
            }
            if line.contains("Development mode should NOT be used") {
                break;
            }
        }
        assert!(!self.token.lock().unwrap().is_empty(), "server not ready");
        std::thread::spawn(move || for _ in lines {});
        let listener = UnixListener::bind(&self.socket).unwrap();
        let token = self.token.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let token = token.lock().unwrap();
                if token.is_empty() {
                    break;
                }
                stream.unwrap().write_all(token.as_bytes()).unwrap();
            }
        });
    }

    fn run(&self, args: &[&str], input: &str) -> Vec<u8> {
        let out = cases::pipe(
            harness::confined("bao")
                .args(args)
                .envs(harness::borrowed(&self.env)),
            input.as_bytes(),
        );
        assert!(out.status.success(), "bao {args:?} failed");
        out.stdout
    }

    fn restrict(&self) {
        self.run(
            &["policy", "write", "-namespace=alice", "blocked", "-"],
            r#"path "secret/data/apps/db" { capabilities = ["deny"] }"#,
        );
        let out = self.run(
            &[
                "token",
                "create",
                "-namespace=alice",
                "-policy=blocked",
                "-renewable=false",
                "-format=json",
            ],
            "",
        );
        let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["auth"]["renewable"], false);
        doc["auth"]["client_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut self.token.lock().unwrap());
    }
}

#[test]
fn tls_and_permissions() {
    if !cases::enabled() {
        return;
    }
    let mut f = harness::Fixture::new();
    let server = Server::start(&mut f, "openbao-to-safix");
    server.run(
        &[
            "kv",
            "put",
            "-namespace=alice",
            "-mount=secret",
            "apps/db",
            "password=-",
        ],
        "matrix-canary-policy",
    );
    let run = |args: &[(&str, &str)]| {
        let mut cmd = f.command(&["sync", "openbao", "--dry-run"]);
        cmd.envs(harness::borrowed(&server.env))
            .envs(args.iter().copied())
            .output()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    for (name, key, setting, expected) in [
        ("tls/unknown-ca", "BAO_CACERT", "", "unknown authority"),
        (
            "tls/wrong-name",
            "BAO_TLS_SERVER_NAME",
            "wrong.invalid",
            "wrong.invalid",
        ),
    ] {
        let out = run(&[(key, setting)]);
        assert!(
            !out.status.success() && String::from_utf8_lossy(&out.stderr).contains(expected),
            "{name}"
        );
        cases::result("openbao", name, "pass");
    }
    server.restrict();
    server.run(&["token", "lookup", "-namespace=alice"], "");
    cases::result("openbao", "non-renewable", "pass");
    let denied = run(&[]);
    let refusal = format!(
        "{}{}",
        String::from_utf8_lossy(&denied.stdout),
        String::from_utf8_lossy(&denied.stderr)
    );
    assert!(!denied.status.success(), "policy accepted the denied read");
    assert!(
        !refusal.contains("bao login"),
        "policy treated as expired token"
    );
    assert!(
        refusal.contains("permission denied") || refusal.contains("403"),
        "read refusal did not identify the denied path"
    );
    cases::result("openbao", "denied-read", "pass");
    server.run(&["token", "revoke", "-namespace=alice", "-self"], "");
    let revoked = run(&[]);
    assert!(
        !revoked.status.success() && String::from_utf8_lossy(&revoked.stderr).contains("bao login")
    );
    cases::result("openbao", "expired-session", "pass");
}

#[test]
fn sealed_server() {
    if !cases::enabled() {
        return;
    }
    let mut f = harness::Fixture::new();
    let server = Server::start(&mut f, "openbao-to-safix");
    server.run(&["operator", "seal"], "");
    let reply = f
        .command(&["sync", "openbao"])
        .envs(harness::borrowed(&server.env))
        .output()
        .unwrap();
    assert!(!reply.status.success());
    assert!(String::from_utf8_lossy(&reply.stderr).contains("bao operator unseal"));
    cases::result("openbao", "sealed", "pass");
}

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    cases::modes("openbao", |mode| {
        let mut f = harness::Fixture::new();
        let server = Server::start(&mut f, mode);
        cases::Cases {
            fixture: &f,
            target: "openbao",
            env: &server.env,
            feed: "",
            other: &|text| {
                server.run(
                    &[
                        "kv",
                        "put",
                        "-namespace=alice",
                        "-mount=secret",
                        "apps/db",
                        "password=-",
                    ],
                    text,
                );
            },
        }
        .at_address(
            mode,
            |moved| {
                let dest = if moved { "elsewhere/db" } else { "apps/old" };
                server.run(
                    &[
                        "kv",
                        "put",
                        "-namespace=alice",
                        "-mount=secret",
                        dest,
                        "password=-",
                    ],
                    "matrix-canary-first",
                );
                server.run(
                    &[
                        "kv",
                        "delete",
                        "-namespace=alice",
                        "-mount=secret",
                        "apps/db",
                    ],
                    "",
                );
            },
            None,
        );
    });
    cases::result("openbao", "tls/namespace", "pass");
}
