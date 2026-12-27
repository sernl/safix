//! Certificates and keys delivered by `safix run` and `safix env` in the
//! encoding a declaration asks for.
//!
//! Every certificate and key is minted here with `openssl`, and what safix
//! delivers is compared with what `openssl` writes from the same material.
//! `checks.safix-key-formats` carries it; a run without it says so and asserts
//! nothing.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::Stdio;

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// The declarations every test here reads, over one stored bundle.
const ENTRIES: &str = "\
TLS = { description = \"the bundle\" }\n\
LEAF = { type = \"x509_certificate\", from = \"TLS\" }\n\
LEAF_DER = { type = \"x509_certificate\", from = \"TLS\", format = \"der\", as_path = true }\n\
CHAIN = { type = \"x509_certificate_chain\", from = \"TLS\" }\n\
ISSUERS = { type = \"x509_issuer_chain\", from = \"TLS\", required = false }\n\
KEY = { type = \"pkcs8_private_key\", from = \"TLS\" }\n\
KEY_DER = { type = \"pkcs8_private_key\", from = \"TLS\", format = \"der\", as_path = true }\n\
CHAINED = { composed = \"chain:${CHAIN}\" }\n";

/// Whether `openssl` can be run, which a check that requires tools refuses to
/// go without.
fn openssl_installed() -> bool {
    let found = std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join("openssl").is_file())
    });
    if !found {
        assert!(
            std::env::var_os("SAFIX_TEST_REQUIRE_TOOLS").is_none(),
            "openssl is not on PATH, and this run requires it"
        );
        eprintln!("openssl is not on PATH; this test asserts nothing here");
    }
    found
}

/// What `openssl <arguments>` writes, given `input`.
fn openssl(arguments: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = harness::confined("openssl")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn openssl_text(arguments: &[&str], input: &str) -> String {
    String::from_utf8(openssl(arguments, input.as_bytes())).unwrap()
}

/// A leaf, its issuer and that one's, and the leaf's key.
struct Material {
    leaf: String,
    issuers: [String; 2],
    key: String,
}

impl Material {
    fn mint(fixture: &Fixture) -> Self {
        let key = || {
            openssl_text(
                &[
                    "genpkey",
                    "-quiet",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                ],
                "",
            )
        };
        let file = |name: &str, contents: &str| -> String {
            let path = fixture.tmpdir().join(name);
            std::fs::write(&path, contents).unwrap();
            path.display().to_string()
        };
        let self_signed = |key: &str, subject: &str| {
            openssl_text(
                &[
                    "req", "-new", "-x509", "-sha256", "-key", key, "-subj", subject, "-days", "2",
                ],
                "",
            )
        };
        let issued = |key: &str, subject: &str, by: &str, by_key: &str| {
            let request = openssl_text(
                &["req", "-new", "-sha256", "-key", key, "-subj", subject],
                "",
            );
            openssl_text(
                &["x509", "-req", "-CA", by, "-CAkey", by_key, "-days", "2"],
                &request,
            )
        };
        let (root_key, middle_key, leaf_key) = (key(), key(), key());
        let root_key = file("root.key", &root_key);
        let root = self_signed(&root_key, "/CN=Fixture Root");
        let root_file = file("root.pem", &root);
        let middle_key = file("middle.key", &middle_key);
        let middle = issued(
            &middle_key,
            "/CN=Fixture Intermediate",
            &root_file,
            &root_key,
        );
        let middle_file = file("middle.pem", &middle);
        let leaf_file = file("leaf.key", &leaf_key);
        Self {
            leaf: issued(
                &leaf_file,
                "/CN=leaf.example.test",
                &middle_file,
                &middle_key,
            ),
            issuers: [middle, root],
            key: leaf_key,
        }
    }

    /// Everything in one value, with text around and between the blocks.
    fn bundle(&self) -> String {
        format!(
            "issued by a test\n{}\nsubject=CN=leaf.example.test\n{}{}\n{}",
            self.key, self.leaf, self.issuers[0], self.issuers[1]
        )
    }

    fn chain(&self) -> String {
        format!("{}{}{}", self.leaf, self.issuers[0], self.issuers[1])
    }
}

/// A repository declaring alice and these `[profiles.default]` entries, its
/// policy written.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n[users.alice]\nrecipient = \"{}\"\n\n[profiles.default]\n{entries}",
            fixture.alice
        ),
    )
    .unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

fn store(fixture: &Fixture, name: &str, value: &str) {
    run(fixture, &["set", "alice", name], Some(value)).expect_success("set");
}

/// What a script given these entries prints on standard output.
fn printed(fixture: &Fixture, only: &[&str], flags: &[&str], script: &str) -> Vec<u8> {
    let mut arguments = vec!["run"];
    arguments.extend_from_slice(flags);
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        arguments.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    for name in only {
        arguments.extend_from_slice(&["--only", name]);
    }
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    run(fixture, &arguments, None).expect_success("run").stdout
}

/// Where a script leaves what it was given for the test to read.
fn left(fixture: &Fixture, name: &str) -> PathBuf {
    fixture.tmpdir().join(name)
}

// Drill: delivering the source of a conversion in place of the converted
// value turns the first comparison red.
#[test]
fn what_run_delivers_is_what_openssl_writes() {
    if !openssl_installed() {
        return;
    }
    let fixture = declared(ENTRIES);
    let material = Material::mint(&fixture);
    let bundle = material.bundle();
    for stored in [
        bundle.clone(),
        bundle.replace('\n', "\r\n"),
        bundle.trim_end().to_owned(),
    ] {
        store(&fixture, "tls", &stored);
        let kept = run(&fixture, &["get", "alice", "tls"], None)
            .expect_success("get")
            .stdout;
        let variable = |name: &str| {
            let entry = name.to_lowercase();
            String::from_utf8(printed(
                &fixture,
                &[&entry],
                &[],
                &format!("printf %s \"${name}\""),
            ))
            .unwrap()
        };
        assert_eq!(variable("LEAF"), openssl_text(&["x509"], &material.leaf));
        assert_eq!(variable("CHAIN"), material.chain());
        assert_eq!(variable("CHAINED"), format!("chain:{}", material.chain()));
        assert_eq!(variable("ISSUERS"), material.issuers.concat());
        assert_eq!(variable("KEY"), openssl_text(&["pkey"], &material.key));

        let (leaf, key) = (left(&fixture, "leaf.der"), left(&fixture, "key.der"));
        printed(
            &fixture,
            &["leaf_der", "key_der"],
            &[],
            &format!(
                "cat \"$LEAF_DER\" > {}; cat \"$KEY_DER\" > {}",
                leaf.display(),
                key.display()
            ),
        );
        assert_eq!(
            std::fs::read(leaf).unwrap(),
            openssl(&["x509", "-outform", "DER"], material.leaf.as_bytes())
        );
        assert_eq!(
            std::fs::read(key).unwrap(),
            openssl(
                &["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"],
                material.key.as_bytes()
            )
        );
        assert_eq!(
            run(&fixture, &["get", "alice", "tls"], None)
                .expect_success("get")
                .stdout,
            kept,
            "delivery changed the stored value"
        );
    }
}

#[test]
fn der_and_pem_inside_another_format_convert_to_pem() {
    if !openssl_installed() {
        return;
    }
    let fixture = declared(
        "RAW = { encoding = \"base64\" }\n\
         LEAF = { type = \"x509_certificate\", from = \"RAW\" }\n\
         DOCUMENT = {}\n\
         TEXT = { from = \"DOCUMENT\", extract = { format = \"json\", pointer = \"/tls/key\" } }\n\
         KEY = { type = \"pkcs8_private_key\", from = \"TEXT\" }\n",
    );
    let material = Material::mint(&fixture);
    let der = openssl(&["x509", "-outform", "DER"], material.leaf.as_bytes());
    let encoded = String::from_utf8(openssl(&["base64", "-A"], &der)).unwrap();
    store(&fixture, "raw", &encoded);
    store(
        &fixture,
        "document",
        &serde_json::json!({ "tls": { "key": material.key } }).to_string(),
    );
    let shown = run(
        &fixture,
        &["env", "--only", "leaf", "--only", "key", "--format", "json"],
        None,
    )
    .expect_success("env");
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["LEAF"], material.leaf);
    assert_eq!(shown["KEY"], material.key);
}

#[test]
fn env_refuses_an_entry_delivered_as_der() {
    if !openssl_installed() {
        return;
    }
    let fixture = declared(ENTRIES);
    store(&fixture, "tls", &Material::mint(&fixture).bundle());
    let refused = fixture
        .run_graphical_env(
            &["env", "--only", "leaf_der", "--format", "json"],
            &[NO_NIX],
        )
        .expect_refusal("DER through env");
    assert_eq!(refused.refusal_code(), "path_not_deliverable");
}

// Drill: leaving `spellings` out of the masked values shows the wrapped base64
// and the PEM `openssl` prints.
#[test]
fn a_converted_value_is_masked_in_each_encoding() {
    if !openssl_installed() {
        return;
    }
    let fixture = declared(ENTRIES);
    let material = Material::mint(&fixture);
    // CRLF, so that no spelling printed below is the stored text's own.
    store(&fixture, "tls", &material.bundle().replace('\n', "\r\n"));
    let body: Vec<&str> = material
        .key
        .lines()
        .filter(|line| !line.starts_with('-'))
        .collect();
    let encoded = body.concat();
    for (entry, script) in [
        ("key_der", "base64 -w0 < \"$KEY_DER\""),
        ("key_der", "base64 < \"$KEY_DER\""),
        ("key_der", "openssl pkey -inform DER -in \"$KEY_DER\""),
        ("key", "printf %s \"$KEY\""),
        ("key", "printf %s \"$KEY\" | base64 -w0"),
        (
            "key",
            "printf %s \"$KEY\" | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 -w0",
        ),
    ] {
        let shown = String::from_utf8(printed(&fixture, &[entry], &["--redact"], script)).unwrap();
        assert!(shown.contains("[REDACTED]"), "{script}: {shown}");
        for piece in encoded
            .as_bytes()
            .chunks(24)
            .filter(|piece| piece.len() > 8)
        {
            let piece = std::str::from_utf8(piece).unwrap();
            assert!(!shown.contains(piece), "{script} shows the key: {shown}");
        }
    }
    let raw = printed(&fixture, &["key_der"], &["--redact"], "cat \"$KEY_DER\"");
    assert_eq!(raw, b"[REDACTED]");
}

// Drill: starting the child before the selection is converted leaves the
// marker behind.
#[test]
fn a_value_that_does_not_convert_starts_nothing_and_is_not_quoted() {
    if !openssl_installed() {
        return;
    }
    let fixture = declared(ENTRIES);
    let material = Material::mint(&fixture);
    let traditional = openssl_text(&["ec"], &material.key);
    let encrypted = openssl_text(
        &["pkcs8", "-topk8", "-passout", "pass:fixture"],
        &material.key,
    );
    let marker = left(&fixture, "started");
    for (entry, stored, says) in [
        ("key", traditional, "an EC private key in SEC 1 form"),
        ("key", encrypted, "an encrypted PKCS#8 private key"),
        ("key", material.leaf.clone(), "holds a certificate"),
        (
            "key",
            [&*material.key, &material.key].concat(),
            "2 private keys",
        ),
        ("leaf", material.key.clone(), "holds a PKCS#8 private key"),
        (
            "chain",
            material.key.replace("PRIVATE KEY", "CERTIFICATE"),
            "labelled as a certificate",
        ),
        (
            "leaf",
            material.leaf.replacen("MII", "M!I", 1),
            "is not base64",
        ),
        ("leaf", "hunter2-canary".to_owned(), "holds no PEM block"),
        ("issuers", material.leaf.clone(), "no issuer"),
    ] {
        store(&fixture, "tls", &stored);
        let refused = fixture
            .run_graphical_env(
                &[
                    "run",
                    "--only",
                    entry,
                    "--",
                    "touch",
                    marker.to_str().unwrap(),
                ],
                &[NO_NIX],
            )
            .expect_refusal(says);
        assert_eq!(refused.refusal_code(), "key_unconvertible", "{says}");
        // The rendering wraps the message inside a border.
        let told: String = refused
            .stderr
            .split(|c: char| c.is_whitespace() || c == '│')
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(told.contains(says) && told.contains(entry), "{told}");
        for line in stored
            .lines()
            .filter(|line| line.len() > 8 && !line.starts_with("-----"))
        {
            assert!(!told.contains(line), "the refusal quotes the value: {told}");
        }
        assert!(!marker.exists(), "{says}: the command started");
    }
}
