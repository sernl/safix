//! The real `passbolt`, `go-passbolt-cli` 0.5.2, reading through safix from a
//! server this file answers for.
//!
//! `passbolt_cli.rs` drives safix against `tests/support/passbolt-stub.rs`, and
//! a stub answers what it was written to answer. This target is the other half:
//! the client nixpkgs packages, logging in with a key made for the test and
//! decrypting what it is sent, against the few routes one read needs, on the
//! loopback interface. The responses follow what `go-passbolt` 0.8.3, the
//! library the client links, parses (`api/auth.go`, `resources.go`,
//! `resource_types.go`, `secrets.go`); how a Passbolt server itself answers is
//! not observed here.
//!
//! The executable is named by `SAFIX_TEST_PASSBOLT`, and `gpg` is on `PATH`.
//! Where the first is not set the test says so and returns, unless
//! `SAFIX_TEST_REQUIRE_PASSBOLT` is set, in which case its absence fails it:
//! the flake check `safix-passbolt-client` sets both.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

const RESOURCE: &str = "11111111-1111-4111-8111-111111111111";
const ABSENT: &str = "33333333-3333-4333-8333-333333333333";
const RESOURCE_TYPE: &str = "669f8c64-242a-59fb-92fc-81f660975fd3";
const PASSPHRASE: &str = "fixture-passphrase";
const VALUE: &str = "line one\nline two";
const LOGIN_TOKEN: &str = "gpgauthv1.3.0|36|10e2074b-f610-42be-8525-100d4e68c481|gpgauthv1.3.0";

/// A gpg home holding one key, whose agent is stopped when it is dropped.
struct Keyring {
    home: PathBuf,
}

impl Keyring {
    fn new() -> Self {
        // Beside no fixture: the agent's socket path has to stay short.
        let home = std::env::temp_dir().join(format!("sfx-pb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        let keyring = Self { home };
        keyring.gpg(
            &[
                "--passphrase",
                PASSPHRASE,
                "--quick-gen-key",
                "alice@example.invalid",
                "default",
                "default",
                "never",
            ],
            b"",
        );
        keyring
    }

    fn gpg(&self, arguments: &[&str], input: &[u8]) -> Vec<u8> {
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.home)
            .args(["--batch", "--yes", "--pinentry-mode", "loopback"])
            .args(["--trust-model", "always", "--armor"])
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("gpg is not on PATH");
        child.stdin.take().unwrap().write_all(input).unwrap();
        let finished = child.wait_with_output().unwrap();
        assert!(
            finished.status.success(),
            "gpg {arguments:?}: {}",
            String::from_utf8_lossy(&finished.stderr)
        );
        finished.stdout
    }

    fn private_key(&self) -> String {
        let key = self.gpg(&["--passphrase", PASSPHRASE, "--export-secret-keys"], b"");
        String::from_utf8(key).unwrap()
    }

    fn encrypted(&self, text: &str) -> String {
        let sealed = self.gpg(
            &["-r", "alice@example.invalid", "--encrypt"],
            text.as_bytes(),
        );
        String::from_utf8(sealed).unwrap()
    }
}

impl Drop for Keyring {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.home)
            .args(["--kill", "all"])
            .status();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// What the server answers with, sealed to the test's key before it starts.
struct Sealed {
    login: String,
    secret: String,
}

/// Answer the client's requests until the process ends, and return where.
fn serve(sealed: Sealed) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            answer(&connection.unwrap(), &sealed);
        }
    });
    format!("http://{address}")
}

/// One request on one connection.
fn answer(connection: &TcpStream, sealed: &Sealed) {
    let mut reader = BufReader::new(connection);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        let header = header.trim().to_ascii_lowercase();
        if header.is_empty() {
            break;
        }
        if let Some(value) = header.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

    let path = request.split(' ').nth(1).unwrap_or("");
    let path = path.split('?').next().unwrap_or("");
    let (code, message, header, body) = match path {
        "/auth/login.json" => match body["gpg_auth"]["user_token_result"].as_str() {
            Some(token) if token == LOGIN_TOKEN => (
                200,
                "ok",
                "Set-Cookie: passbolt_session=fixture; path=/\r\n".to_owned(),
                json!({}),
            ),
            Some(_) => (400, "The authentication failed.", String::new(), json!("")),
            None => (
                400,
                "The authentication failed.",
                format!("X-GPGAuth-User-Auth-Token: {}\r\n", percent(&sealed.login)),
                json!(""),
            ),
        },
        "/users/me.json" => (
            200,
            "ok",
            "Set-Cookie: csrfToken=fixture; path=/\r\n".to_owned(),
            json!({ "id": "22222222-2222-4222-8222-222222222222" }),
        ),
        "/settings.json" => (
            200,
            "ok",
            String::new(),
            json!({ "passbolt": { "plugins": {} } }),
        ),
        "/auth/logout.json" => (200, "ok", String::new(), json!("")),
        _ if path == format!("/resources/{RESOURCE}.json") => (
            200,
            "ok",
            String::new(),
            json!({
                "id": RESOURCE, "name": "grafana", "username": "alice",
                "uri": "https://grafana.example.invalid", "resource_type_id": RESOURCE_TYPE,
            }),
        ),
        _ if path == format!("/resource-types/{RESOURCE_TYPE}.json") => (
            200,
            "ok",
            String::new(),
            json!({
                "id": RESOURCE_TYPE,
                "slug": "password-and-description",
                "definition": {
                    "resource": { "type": "object" },
                    "secret": {
                        "type": "object",
                        "required": ["password"],
                        "properties": {
                            "password": { "type": "string" },
                            "description": { "type": "string" },
                        },
                    },
                },
            }),
        ),
        _ if path == format!("/secrets/resource/{RESOURCE}.json") => (
            200,
            "ok",
            String::new(),
            json!({ "resource_id": RESOURCE, "data": sealed.secret }),
        ),
        _ => (
            404,
            "The resource does not exist.",
            String::new(),
            json!(""),
        ),
    };
    let status = if code == 200 { "success" } else { "error" };
    let printed = json!({
        "header": { "status": status, "code": code, "message": message, "url": path },
        "body": body,
    })
    .to_string();
    let mut connection = connection;
    write!(
        connection,
        "HTTP/1.1 {code} Answer\r\n{header}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{printed}",
        printed.len()
    )
    .unwrap();
}

/// Every byte percent-encoded, which the client undoes with `QueryUnescape`.
fn percent(text: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in text.bytes() {
        let _ = write!(encoded, "%{byte:02X}");
    }
    encoded
}

/// The environment one run reads the server with.
fn environment(program: &Path, server: &str, key: &str, passphrase: &str) -> Vec<(String, String)> {
    let configuration = program.with_file_name("passbolt-config");
    [
        ("SAFIX_PASSBOLT", program.to_str().unwrap()),
        ("XDG_CONFIG_HOME", configuration.to_str().unwrap()),
        ("SERVERADDRESS", server),
        ("USERPRIVATEKEY", key),
        ("USERPASSWORD", passphrase),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

#[test]
fn safix_reads_a_resource_through_the_real_client_and_tells_its_refusals_apart() {
    let Some(client) = std::env::var_os("SAFIX_TEST_PASSBOLT") else {
        assert!(
            std::env::var_os("SAFIX_TEST_REQUIRE_PASSBOLT").is_none(),
            "SAFIX_TEST_REQUIRE_PASSBOLT is set and SAFIX_TEST_PASSBOLT names no passbolt"
        );
        eprintln!("skipped, SAFIX_TEST_PASSBOLT names no passbolt");
        return;
    };
    let keyring = Keyring::new();
    let key = keyring.private_key();
    let server = serve(Sealed {
        login: keyring.encrypted(LOGIN_TOKEN),
        secret: keyring.encrypted(&json!({ "password": VALUE, "description": "" }).to_string()),
    });

    let mut fixture = Fixture::new();
    for (id, name, resource) in [
        ("held", "pull-me", RESOURCE),
        ("missing", "pull-nothing", ABSENT),
    ] {
        fixture.seed_output(name, ALICE_FILE);
        fixture.seed_store_mapping(
            "passbolt",
            id,
            "passbolt-to-safix",
            ("alice", name),
            &json!({ "id": resource }),
            &json!({ "username": "alice", "url": "https://grafana.example.invalid" }),
        );
        fixture
            .run_with(&["set", "alice", name], "safix-before")
            .expect_success("seeding the safix side");
    }
    // The guard admits a program inside the fixture's scratch directory; the
    // server address above is this process's own.
    let program = fixture.work.join("passbolt");
    std::os::unix::fs::symlink(&client, &program).unwrap();

    let extra = environment(&program, &server, &key, PASSPHRASE);
    let run = fixture
        .run_env(&["sync", "passbolt"], None, &borrowed(&extra))
        .expect_refusal("one resource that is there and one that is not");
    run.says("alice.pull-me  passbolt-to-safix  pulled");
    run.says(&format!("Passbolt holds no item at '{ABSENT}'"));
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), VALUE);
    assert_eq!(fixture.value(ALICE_FILE, "pull-nothing"), "safix-before");
    fixture
        .run_env(&["audit", "passbolt", "held"], None, &borrowed(&extra))
        .expect_success("the value and both fields agree");

    // A passphrase the key refuses, and one nobody configured: the client asks
    // for it on standard input, which is closed.
    for passphrase in ["not-the-passphrase", ""] {
        let extra = environment(&program, &server, &key, passphrase);
        let refused = fixture
            .run_graphical_env(&["sync", "passbolt"], &borrowed(&extra))
            .expect_refusal("a client that cannot unlock its key");
        assert_eq!(refused.refusal_code(), "manager_signed_out");
    }
}
