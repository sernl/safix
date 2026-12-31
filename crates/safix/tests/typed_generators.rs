//! Typed generators: each type mints the shape it promises, and a key type's
//! halves belong together, judged by the tool that would consume them rather
//! than by safix's own reading of them.
//!
//! The tools are the ones on `PATH`. `age-keygen`, `ssh-keygen` and `gpg` are
//! among the backends every check carries; `wg`, `openssl` and a `python3` with
//! `cryptography` are carried by `checks.safix-typed-generator-tools` alone,
//! which sets `SAFIX_TEST_REQUIRE_TOOLS` so that a missing one fails there.
//! Anywhere else a test whose tool is absent says so and asserts nothing, so
//! the whole-suite run stays honest about what it did not check.
//!
//! The `x509_identity` and `command` tests run their fragments inside the
//! sandbox, so they also need the envelope, and ask the runtime's own probe for
//! it through `harness::envelope_or_skip` rather than looking for a backend by
//! name: darwin's backend is the system's `sandbox-exec`, not `bwrap`.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::io::Write as _;
use std::process::Stdio;

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

/// A typed generator record as the resolver projects it.
fn typed(kind: &str, options: &Value, files: &Value) -> Value {
    json!({
        "type": kind,
        "options": options,
        "script": "",
        "network": false,
        "runtimeInputs": ["coreutils"],
        "prompts": {}, "dependencies": [], "files": files,
        "share": false, "validation": null, "description": null,
    })
}

/// Where a public output of alice's lands.
fn public_path(name: &str) -> String {
    format!("public/safix/users/alice/{name}/value")
}

/// Run a tool over standard input and return its standard output.
fn piped(program: &str, arguments: &[&str], input: &[u8]) -> String {
    let mut child = harness::confined(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|cause| panic!("{program} did not start: {cause}"));
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{program} {arguments:?} failed");
    String::from_utf8(output.stdout).unwrap()
}

/// Write a private value to an owner-only file under the fixture's tmpfs.
///
/// The harness reads a value with its trailing newlines removed, and
/// `ssh-keygen` refuses an OpenSSH key whose last line has none, so one is
/// written back.
fn private_file(fixture: &Fixture, name: &str, value: &str) -> std::path::PathBuf {
    let path = fixture.work.join("tmp").join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    path
}

/// Whether a tool is on `PATH`. Absent, it fails the run when the check that
/// carries it says it must be there, and is reported and skipped otherwise.
fn installed(tool: &str) -> bool {
    let found = std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join(tool).is_file())
    });
    if !found {
        assert!(
            std::env::var_os("SAFIX_TEST_REQUIRE_TOOLS").is_none(),
            "{tool} is not on PATH, and this run requires it"
        );
        eprintln!("{tool} is not on PATH; this test asserts nothing here");
    }
    found
}

/// The key type and blob of an `authorized_keys` line, without its comment.
fn key_of(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The command lines of the `gpg-agent` processes whose home is inside
/// `staging`, the one staging directory a fixture's runs use. Empty where there
/// is no `/proc` to read.
///
/// That fixture's alone: the tests of this binary run in parallel threads of
/// one process and the machine runs other suites, and whether their agents
/// have exited yet says nothing about this run's.
fn staged_agents(staging: &std::path::Path) -> Vec<String> {
    let ours = format!("--homedir {}/", staging.display());
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok())
        .map(|line| String::from_utf8_lossy(&line).replace('\0', " "))
        .filter(|line| line.contains("gpg-agent") && line.contains(&ours))
        .collect()
}

#[test]
fn every_in_process_type_mints_its_shape() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let declared = [
        (
            "password",
            json!({ "length": 40, "charset": "alphanumeric" }),
        ),
        ("passphrase", json!({ "words": 7, "separator": "-" })),
        (
            "mnemonic",
            json!({ "algorithm": "bip39", "words": 24, "language": "english" }),
        ),
        ("hex", json!({ "bytes": 16 })),
        ("base64", json!({ "bytes": 32 })),
        ("uuid", json!({})),
    ];
    for (kind, options) in &declared {
        fixture.seed_generator(kind, ALICE_FILE, &[], &typed(kind, options, &json!({})));
    }
    fixture
        .run(&["generate", "alice"])
        .expect_success("minting every in-process type");

    let password = fixture.value(ALICE_FILE, "password");
    assert_eq!(password.len(), 40, "{password}");
    assert!(password.bytes().all(|byte| byte.is_ascii_alphanumeric()));

    let passphrase = fixture.value(ALICE_FILE, "passphrase");
    let words: Vec<&str> = passphrase.split('-').collect();
    assert_eq!(words.len(), 7, "{passphrase}");
    assert!(
        words
            .iter()
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase()))
    );

    assert_eq!(fixture.value(ALICE_FILE, "mnemonic").split(' ').count(), 24);

    let hex = fixture.value(ALICE_FILE, "hex");
    assert_eq!(hex.len(), 32, "{hex}");
    assert!(
        hex.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );

    let base64 = fixture.value(ALICE_FILE, "base64");
    let decoded = harness::confined("base64")
        .arg("-d")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(base64.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap().stdout
        })
        .unwrap();
    assert_eq!(decoded.len(), 32, "{base64}");

    let uuid = fixture.value(ALICE_FILE, "uuid");
    let groups: Vec<&str> = uuid.split('-').collect();
    assert_eq!(
        groups.iter().map(|group| group.len()).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12],
        "{uuid}"
    );
    assert!(groups[2].starts_with('4'), "not version 4: {uuid}");
    assert!(
        matches!(groups[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
        "not the RFC 9562 variant: {uuid}"
    );
}

#[test]
fn the_wireguard_public_half_is_what_wg_derives() {
    if !installed("wg") {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "wg-key",
        ALICE_FILE,
        &["wg-public"],
        &typed(
            "wireguard_private_key",
            &json!({}),
            &json!({ "wg-public": { "secret": false, "output": "public" } }),
        ),
    );
    fixture.seed_public_output("wg-public", &public_path("wg-public"));
    fixture
        .run(&["generate", "alice", "wg-key"])
        .expect_success("the wireguard keypair");

    let private = fixture.value(ALICE_FILE, "wg-key");
    let public = fixture.public_value(&public_path("wg-public"));
    assert_eq!(
        piped("wg", &["pubkey"], private.as_bytes()).trim_end(),
        public
    );
    assert!(
        !public.ends_with('\n'),
        "a composed single-line value carries no newline"
    );
}

/// The stored `wireguard_private_key` is clamped as X25519 asks: bits 0 to 2
/// and 255 clear, bit 254 set. `wg pubkey` and `age-keygen -y` clamp whatever
/// they read, so the test above passes over an unclamped key and only this
/// one sees it. Four keys, because an unclamped draw has those bits by chance
/// one time in 32.
#[test]
fn the_private_key_is_clamped() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let names = ["wg-0", "wg-1", "wg-2", "wg-3"];
    for name in names {
        let public = format!("{name}-public");
        let mut files = serde_json::Map::new();
        files.insert(
            public.clone(),
            json!({ "secret": false, "output": "public" }),
        );
        fixture.seed_generator(
            name,
            ALICE_FILE,
            &[public.as_str()],
            &typed("wireguard_private_key", &json!({}), &Value::Object(files)),
        );
        fixture.seed_public_output(&public, &public_path(&public));
    }
    for name in names {
        fixture
            .run(&["generate", "alice", name])
            .expect_success("the wireguard key");
        let private = fixture.value(ALICE_FILE, name);
        let key = harness::confined("base64")
            .arg("-d")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map(|mut child| {
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(private.as_bytes())
                    .unwrap();
                child.wait_with_output().unwrap().stdout
            })
            .unwrap();
        assert_eq!(key.len(), 32, "{name}: {private}");
        assert_eq!(key[0] & 0x07, 0, "{name}: bits 0 to 2 are not clear");
        assert_eq!(key[31] & 0x80, 0, "{name}: bit 255 is not clear");
        assert_eq!(key[31] & 0x40, 0x40, "{name}: bit 254 is not set");
    }
}

#[test]
fn the_age_recipient_is_what_age_keygen_derives() {
    let mut fixture = Fixture::new();
    let (identity, recipient) = mint_age(&mut fixture, false);
    assert!(
        identity.starts_with("AGE-SECRET-KEY-1"),
        "not a native identity"
    );
    let file = private_file(&fixture, "identity.txt", &identity);
    let derived = harness::confined("age-keygen")
        .arg("-y")
        .arg(&file)
        .output()
        .unwrap();
    assert!(derived.status.success());
    assert_eq!(
        String::from_utf8(derived.stdout).unwrap().trim_end(),
        recipient
    );
}

/// Mint one `age_identity` for alice and return it with its recipient.
fn mint_age(fixture: &mut Fixture, hybrid: bool) -> (String, String) {
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "age-identity",
        ALICE_FILE,
        &["age-recipient"],
        &typed(
            "age_identity",
            &json!({ "hybrid": hybrid }),
            &json!({ "age-recipient": { "secret": false, "output": "recipient" } }),
        ),
    );
    fixture.seed_public_output("age-recipient", &public_path("age-recipient"));
    fixture
        .run(&["generate", "alice", "age-identity"])
        .expect_success("the age identity");
    (
        fixture.value(ALICE_FILE, "age-identity"),
        fixture.public_value(&public_path("age-recipient")),
    )
}

/// What the identity was encrypted to, `age -r` in and `age -d -i` out, for a
/// native and a hybrid identity both.
#[test]
fn the_age_recipient_opens_what_the_identity_was_encrypted_to() {
    const PLAINTEXT: &str = "sealed to the minted recipient";
    for hybrid in [false, true] {
        let mut fixture = Fixture::new();
        let (identity, recipient) = mint_age(&mut fixture, hybrid);
        let sealed = piped("age", &["--armor", "-r", &recipient], PLAINTEXT.as_bytes());
        let file = private_file(&fixture, "identity.txt", &identity);
        let mut child = harness::confined("age")
            .arg("-d")
            .arg("-i")
            .arg(&file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(sealed.as_bytes())
            .unwrap();
        let opened = child.wait_with_output().unwrap();
        assert!(
            opened.status.success(),
            "hybrid = {hybrid}: the identity does not open what its recipient sealed: {}",
            String::from_utf8_lossy(&opened.stderr)
        );
        assert_eq!(
            String::from_utf8(opened.stdout).unwrap(),
            PLAINTEXT,
            "hybrid = {hybrid}"
        );
    }
}

#[test]
fn a_hybrid_identity_is_pq() {
    let mut fixture = Fixture::new();
    let (identity, recipient) = mint_age(&mut fixture, true);
    assert!(
        identity.starts_with("AGE-SECRET-KEY-PQ-1"),
        "not a hybrid identity"
    );
    assert!(recipient.starts_with("age1pq1"), "not a hybrid recipient");
    let file = private_file(&fixture, "identity.txt", &identity);
    let derived = harness::confined("age-keygen")
        .arg("-y")
        .arg(&file)
        .output()
        .unwrap();
    assert!(derived.status.success());
    assert_eq!(
        String::from_utf8(derived.stdout).unwrap().trim_end(),
        recipient
    );
}

#[test]
fn the_public_line_is_what_ssh_keygen_derives() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "deploy-key",
        ALICE_FILE,
        &["deploy-key-pub"],
        &typed(
            "ssh_private_key",
            &json!({ "algorithm": "ed25519", "comment": "deploy@example.org" }),
            &json!({ "deploy-key-pub": { "secret": false, "output": "public" } }),
        ),
    );
    fixture.seed_public_output("deploy-key-pub", &public_path("deploy-key-pub"));
    fixture
        .run(&["generate", "alice", "deploy-key"])
        .expect_success("the ssh key");

    let private = fixture.value(ALICE_FILE, "deploy-key");
    let public = fixture.public_value(&public_path("deploy-key-pub"));
    assert!(public.starts_with("ssh-ed25519 "), "{public}");
    assert!(
        public.trim_end().ends_with(" deploy@example.org"),
        "{public}"
    );
    let file = private_file(&fixture, "deploy-key", &private);
    let derived = harness::confined("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        derived.status.success(),
        "ssh-keygen could not read the stored private key: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
    assert_eq!(
        key_of(&String::from_utf8(derived.stdout).unwrap()),
        key_of(&public)
    );
}

#[test]
fn the_rsa_public_half_is_what_ssh_keygen_derives() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "rsa-key",
        ALICE_FILE,
        &["rsa-public"],
        &typed(
            "rsa_private_key",
            &json!({ "bits": 2048 }),
            &json!({ "rsa-public": { "secret": false, "output": "public" } }),
        ),
    );
    fixture.seed_public_output("rsa-public", &public_path("rsa-public"));
    fixture
        .run(&["generate", "alice", "rsa-key"])
        .expect_success("the rsa key");

    let private = fixture.value(ALICE_FILE, "rsa-key");
    assert!(
        private.starts_with("-----BEGIN RSA PRIVATE KEY-----"),
        "not PKCS#1"
    );
    let public = fixture.public_value(&public_path("rsa-public"));
    assert!(
        public.starts_with("-----BEGIN PUBLIC KEY-----"),
        "not SubjectPublicKeyInfo"
    );
    let file = private_file(&fixture, "rsa-key", &private);
    let line = harness::confined("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    assert!(line.status.success());
    let line_file = private_file(
        &fixture,
        "rsa-key.pub",
        &String::from_utf8(line.stdout).unwrap(),
    );
    let pkcs8 = harness::confined("ssh-keygen")
        .args(["-e", "-m", "PKCS8", "-f"])
        .arg(&line_file)
        .output()
        .unwrap();
    assert!(pkcs8.status.success());
    assert_eq!(
        String::from_utf8(pkcs8.stdout).unwrap().trim_end(),
        public.trim_end()
    );
}

#[test]
fn a_jwk_carries_the_public_parameters_of_its_private_half() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    for (name, options) in [
        (
            "jwk-ed25519",
            json!({ "algorithm": "ed25519", "kid": "one" }),
        ),
        ("jwk-p256", json!({ "algorithm": "p256" })),
        ("jwk-rsa", json!({ "algorithm": "rsa", "bits": 2048 })),
    ] {
        let public = format!("{name}-pub");
        fixture.seed_generator(
            name,
            ALICE_FILE,
            &[&public],
            &typed(
                "jwk_private_key",
                &options,
                &json!({ public.clone(): { "secret": false, "output": "public" } }),
            ),
        );
        fixture.seed_public_output(&public, &public_path(&public));
    }
    fixture
        .run(&["generate", "alice"])
        .expect_success("the jwks");

    for (name, kty, private_members) in [
        ("jwk-ed25519", "OKP", &["d"][..]),
        ("jwk-p256", "EC", &["d"][..]),
        ("jwk-rsa", "RSA", &["d", "p", "q", "dp", "dq", "qi"][..]),
    ] {
        let private: Value = serde_json::from_str(&fixture.value(ALICE_FILE, name)).unwrap();
        let public: Value =
            serde_json::from_str(&fixture.public_value(&public_path(&format!("{name}-pub"))))
                .unwrap();
        assert_eq!(private["kty"], kty, "{name}");
        for member in private_members {
            assert!(private[member].is_string(), "{name} lacks {member}");
            assert!(
                public.get(*member).is_none(),
                "{name}'s public half carries {member}"
            );
        }
        for (member, value) in public.as_object().unwrap() {
            if member != "key_ops" {
                assert_eq!(
                    &private[member], value,
                    "{name}: {member} differs between the halves"
                );
            }
        }
        assert_eq!(public["key_ops"], json!(["verify"]), "{name}");
    }
}

/// A signature made with each private JWK verifies under its public half, read
/// by `cryptography` from the members alone: the RSA key is rebuilt from its
/// CRT parameters, which that library checks for consistency.
#[test]
fn a_jwk_signs_what_its_public_half_verifies() {
    const VERIFY: &str = r#"
import base64, json, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
private, public = json.loads(sys.argv[1]), json.loads(sys.argv[2])
def b(key, member):
    text = key[member]
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
def n(key, member):
    return int.from_bytes(b(key, member), "big")
message = b"safix typed generator"
if private["kty"] == "OKP":
    signature = ed25519.Ed25519PrivateKey.from_private_bytes(b(private, "d")).sign(message)
    ed25519.Ed25519PublicKey.from_public_bytes(b(public, "x")).verify(signature, message)
elif private["kty"] == "EC":
    signature = ec.derive_private_key(n(private, "d"), ec.SECP256R1()).sign(message, ec.ECDSA(hashes.SHA256()))
    ec.EllipticCurvePublicNumbers(n(public, "x"), n(public, "y"), ec.SECP256R1()).public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
else:
    numbers = rsa.RSAPublicNumbers(n(private, "e"), n(private, "n"))
    key = rsa.RSAPrivateNumbers(n(private, "p"), n(private, "q"), n(private, "d"), n(private, "dp"), n(private, "dq"), n(private, "qi"), numbers).private_key()
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    rsa.RSAPublicNumbers(n(public, "e"), n(public, "n")).public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
"#;
    let usable = installed("python3")
        && harness::confined("python3")
            .args(["-c", "import cryptography"])
            .status()
            .is_ok_and(|status| status.success());
    if !usable {
        assert!(
            std::env::var_os("SAFIX_TEST_REQUIRE_TOOLS").is_none(),
            "python3 cannot import cryptography, and this run requires it"
        );
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    for (name, options) in [
        ("jwk-ed25519", json!({ "algorithm": "ed25519" })),
        ("jwk-p256", json!({ "algorithm": "p256" })),
        ("jwk-rsa", json!({ "algorithm": "rsa", "bits": 2048 })),
    ] {
        let public = format!("{name}-pub");
        fixture.seed_generator(
            name,
            ALICE_FILE,
            &[&public],
            &typed(
                "jwk_private_key",
                &options,
                &json!({ public.clone(): { "secret": false, "output": "public" } }),
            ),
        );
        fixture.seed_public_output(&public, &public_path(&public));
    }
    fixture
        .run(&["generate", "alice"])
        .expect_success("the jwks");
    for name in ["jwk-ed25519", "jwk-p256", "jwk-rsa"] {
        let verified = harness::confined("python3")
            .args(["-c", VERIFY])
            .arg(fixture.value(ALICE_FILE, name))
            .arg(fixture.public_value(&public_path(&format!("{name}-pub"))))
            .status()
            .unwrap();
        assert!(
            verified.success(),
            "{name}: the public half does not verify what the private half signed"
        );
    }
}

/// Runs its fragment in the sandbox, with `openssl` from the check.
#[test]
fn the_x509_identity_carries_its_declaration_and_its_halves_agree() {
    if !installed("openssl") || !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let mut record = typed(
        "x509_identity",
        &json!({
            "san": ["dns:api.example.org", "ip:192.0.2.10"],
            "usages": ["server_auth", "client_auth"],
            "valid_for": "30d",
            "issuer": "self_signed",
            "algorithm": "p256",
        }),
        &json!({
            "tls-cert": { "secret": false, "output": "certificate" },
            "tls-key": { "secret": true, "output": "private_key" },
        }),
    );
    record["runtimeInputs"] = json!(["openssl", "coreutils"]);
    fixture.seed_generator("tls", ALICE_FILE, &["tls-cert", "tls-key"], &record);
    fixture.seed_public_output("tls-cert", &public_path("tls-cert"));
    fixture.seed_output("tls-key", ALICE_FILE);
    fixture
        .run(&["generate", "alice", "tls"])
        .expect_success("the x509 identity");

    let certificate = fixture.public_value(&public_path("tls-cert"));
    let shown = piped(
        "openssl",
        &[
            "x509",
            "-noout",
            "-ext",
            "subjectAltName,extendedKeyUsage",
            "-dates",
        ],
        certificate.as_bytes(),
    );
    for expected in [
        "DNS:api.example.org",
        "IP Address:192.0.2.10",
        "TLS Web Server Authentication",
        "TLS Web Client Authentication",
        "notAfter=",
    ] {
        assert!(
            shown.contains(expected),
            "{expected} missing from:\n{shown}"
        );
    }
    let key_public = piped(
        "openssl",
        &["pkey", "-pubout"],
        fixture.value(ALICE_FILE, "tls-key").as_bytes(),
    );
    let certificate_public = piped(
        "openssl",
        &["x509", "-noout", "-pubkey"],
        certificate.as_bytes(),
    );
    assert_eq!(
        key_public, certificate_public,
        "the private key is not the certificate's"
    );

    let decoded = harness::confined("base64")
        .arg("-d")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(fixture.value(ALICE_FILE, "tls").as_bytes())
                .unwrap();
            child.wait_with_output().unwrap().stdout
        })
        .unwrap();
    let pkcs12 = fixture.work.join("tmp").join("tls.p12");
    std::fs::write(&pkcs12, decoded).unwrap();
    let bundled = harness::confined("openssl")
        .args(["pkcs12", "-passin", "pass:", "-nokeys", "-in"])
        .arg(&pkcs12)
        .output()
        .unwrap();
    assert!(
        bundled.status.success(),
        "the identity is not an empty-password PKCS#12"
    );
    let bundled = String::from_utf8(bundled.stdout).unwrap();
    let begin = bundled
        .find("-----BEGIN CERTIFICATE-----")
        .expect("no certificate in the PKCS#12");
    assert_eq!(bundled[begin..].trim_end(), certificate.trim_end());
}

/// A `command` generator's record, as the resolver projects it.
fn command(line: &str, network: bool) -> Value {
    let mut record = typed("command", &json!({ "command": line }), &json!({}));
    record["network"] = json!(network);
    record
}

/// Runs in the sandbox, as every `command` does.
#[test]
fn a_command_value_is_its_exact_output() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "token",
        ALICE_FILE,
        &[],
        &command("printf '  kept\\tas written'; printf 'not-kept' >&2", false),
    );
    fixture
        .run(&["generate", "alice", "token"])
        .expect_success("the command");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "  kept\tas written");
}

/// Runs in the sandbox.
#[test]
fn whitespace_only_output_writes_nothing() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "blank",
        ALICE_FILE,
        &[],
        &command("printf ' \\n\\t\\n'", false),
    );
    let head = fixture.head();
    let refused = fixture
        .run_graphical(&["generate", "alice", "blank"])
        .expect_refusal("a command that printed only whitespace");
    assert_eq!(
        refused.refusal_code(),
        "generator_produced_nothing",
        "{}",
        refused.combined()
    );
    assert_eq!(
        fixture.head(),
        head,
        "a whitespace-only value was committed"
    );
}

/// Runs in the sandbox. The same line run unconfined reads the file, so its
/// failure confined is the envelope's doing rather than the line's.
#[test]
fn a_command_cannot_read_the_operators_home() {
    const CANARY: &str = "CANARY-in-the-operators-home";
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let canary = fixture.work.join("operator-canary");
    std::fs::write(&canary, CANARY).unwrap();
    let line = format!("cat '{}'", canary.display());
    let unconfined = harness::confined("bash")
        .args(["-c", &line])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(unconfined.stdout).unwrap(),
        CANARY,
        "the line does not read the file even unconfined, so the confined run establishes nothing"
    );

    fixture.seed_generator("reader", ALICE_FILE, &[], &command(&line, false));
    let head = fixture.head();
    let refused = fixture
        .run_graphical(&["generate", "alice", "reader"])
        .expect_refusal("a command reading the operator's home");
    assert_eq!(
        refused.refusal_code(),
        "generator_failed",
        "{}",
        refused.combined()
    );
    refused.silent_about(CANARY);
    assert_eq!(fixture.head(), head, "a refused command committed");
}

/// Runs in the sandbox. The connection is to this process's own listener, so
/// whether it arrives is read on both ends.
///
/// A connection is the command's only when it carries the token the command
/// writes the moment it connects. The listener is a loopback port like any
/// other, and a host process that watches for new listening ports and probes
/// them — a development tunnel's port detector does exactly that — can connect
/// while the run is slow; such a connection carries nothing of the command's
/// and says nothing about the sandbox. The command has written its token
/// before it exits and the run waits for it to exit, so by the time the run
/// returns a connection it made is already queued with the token in it.
#[test]
fn a_command_obeys_the_platforms_loopback_policy() {
    if !harness::envelope_or_skip() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = format!("CANARY-dialled-{port}");
    let line = format!(
        "if (exec 3<>/dev/tcp/127.0.0.1/{port} && printf '{token}' >&3) 2>/dev/null; then printf reached; else printf isolated; fi"
    );
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator("probe", ALICE_FILE, &[], &command(&line, false));
    fixture
        .run(&["generate", "alice", "probe"])
        .expect_success("the undeclared command");
    // The Nix profile on Darwin permits localhost even without a grant.
    let local = cfg!(target_os = "macos");
    let expected = if local { "reached" } else { "isolated" };
    assert_eq!(fixture.value(ALICE_FILE, "probe"), expected);
    assert_eq!(dialled_with(&listener, &token), local);

    fixture.edit_generator("probe", &command(&line, true));
    fixture
        .run(&["generate", "--regenerate", "alice", "probe"])
        .expect_success("the granted command");
    assert_eq!(fixture.value(ALICE_FILE, "probe"), "reached");
    assert!(
        dialled_with(&listener, &token),
        "the granted command reached no listener"
    );
}

/// A UDP connect selects a remote peer without sending a datagram.
/// Use a documentation address outside the Nix profile's localhost exception.
#[cfg(target_os = "macos")]
#[test]
fn a_command_needs_the_grant_to_connect_beyond_localhost() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let line = "if (exec 3<>/dev/udp/192.0.2.1/9) 2>/dev/null; then printf reached; else printf isolated; fi";
    fixture.seed_generator("probe", ALICE_FILE, &[], &command(line, false));
    fixture
        .run(&["generate", "alice", "probe"])
        .expect_success("the undeclared command");
    assert_eq!(fixture.value(ALICE_FILE, "probe"), "isolated");
    fixture.edit_generator("probe", &command(line, true));
    fixture
        .run(&["generate", "--regenerate", "alice", "probe"])
        .expect_success("the granted command");
    assert_eq!(fixture.value(ALICE_FILE, "probe"), "reached");
}

/// Whether any connection waiting on `listener` carries `token`, accepting and
/// reading every one that is waiting.
///
/// A connection that says nothing within a second is somebody else's probe.
fn dialled_with(listener: &std::net::TcpListener, token: &str) -> bool {
    use std::io::Read as _;

    listener.set_nonblocking(true).unwrap();
    let mut carried = false;
    while let Ok((mut stream, _)) = listener.accept() {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut said = Vec::new();
        let _ = stream.read_to_end(&mut said);
        carried |= String::from_utf8_lossy(&said).contains(token);
    }
    carried
}

/// Needs `gpg`, which the check provides.
#[test]
fn the_openpgp_key_imports_and_has_the_requested_capabilities() {
    if !installed("gpg") {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "pgp-key",
        ALICE_FILE,
        &["pgp-public", "pgp-fingerprint"],
        &typed(
            "openpgp_private_key",
            &json!({ "user_id": "Alice <alice@example.org>", "algorithm": "ed25519", "capabilities": ["sign"] }),
            &json!({
                "pgp-public": { "secret": false, "output": "public" },
                "pgp-fingerprint": { "secret": false, "output": "fingerprint" },
            }),
        ),
    );
    fixture.seed_public_output("pgp-public", &public_path("pgp-public"));
    fixture.seed_public_output("pgp-fingerprint", &public_path("pgp-fingerprint"));
    fixture
        .run(&["generate", "alice", "pgp-key"])
        .expect_success("the openpgp key");
    // What is synchronous with the run returning: the staging root, and the
    // agent's home with the private key in it, are already gone.
    let staging = fixture.staging_dir();
    assert_eq!(
        std::fs::read_dir(&staging).unwrap().count(),
        0,
        "the mint left its staging root, and the agent's home in it, behind"
    );
    // What is eventual: the agent's own exit. It watches its socket and its home
    // through inotify and shuts down when they are removed, which needs it to be
    // scheduled, and a loaded machine can take seconds to do that. Its home is
    // gone by then, so what outlives the run for that long is a process of the
    // operator's own with no keys on disk to serve. The cap is generous because
    // it bounds a wait on an exit that is already under way rather than a
    // promise of speed.
    let started = std::time::Instant::now();
    while !staged_agents(&staging).is_empty()
        && started.elapsed() < std::time::Duration::from_secs(60)
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        staged_agents(&staging),
        Vec::<String>::new(),
        "a gpg-agent the mint started was still running {:?} after the run returned",
        started.elapsed()
    );

    let fingerprint = fixture.public_value(&public_path("pgp-fingerprint"));
    assert_eq!(fingerprint.len(), 40, "{fingerprint}");
    let home = fixture.work.join("tmp/gnupg");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let listed = piped(
        "gpg",
        &[
            "--homedir",
            home.to_str().unwrap(),
            "--batch",
            "--with-colons",
            "--show-keys",
        ],
        fixture.public_value(&public_path("pgp-public")).as_bytes(),
    );
    let fprs: Vec<&str> = listed
        .lines()
        .filter(|line| line.starts_with("fpr:"))
        .filter_map(|line| line.split(':').nth(9))
        .collect();
    assert_eq!(
        fprs.first().copied(),
        Some(fingerprint.as_str()),
        "{listed}"
    );
    assert!(
        !listed.lines().any(|line| line.starts_with("sub:")
            && line
                .split(':')
                .nth(11)
                .is_some_and(|caps| caps.contains('e'))),
        "a signing-only key has an encryption subkey:\n{listed}"
    );
    let secret = fixture.value(ALICE_FILE, "pgp-key");
    piped(
        "gpg",
        &["--homedir", home.to_str().unwrap(), "--batch", "--import"],
        secret.as_bytes(),
    );
    let killed = harness::confined("gpgconf")
        .args(["--homedir", home.to_str().unwrap(), "--kill", "all"])
        .status()
        .unwrap();
    assert!(killed.success(), "the test's own gpg-agent outlived it");
}

#[test]
fn a_missing_tool_names_its_variable_and_writes_nothing() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "deploy-key",
        ALICE_FILE,
        &[],
        &typed(
            "ssh_private_key",
            &json!({ "algorithm": "ed25519" }),
            &json!({}),
        ),
    );
    let head = fixture.head();
    let refused = fixture
        .run_graphical_env(
            &["generate", "alice", "deploy-key"],
            &[("SAFIX_SSH_KEYGEN", "/nonexistent/safix-test/ssh-keygen")],
        )
        .expect_refusal("a mint whose tool is missing");
    assert_eq!(
        refused.refusal_code(),
        "generator_tool_failed",
        "{}",
        refused.combined()
    );
    refused.says("SAFIX_SSH_KEYGEN");
    assert_eq!(fixture.head(), head, "a failed mint committed");
}

/// The `safix.toml` a project without nix writes: a password, a `wireguard`
/// pair and an SSH key, each public half published.
fn declared(fixture: &Fixture, extra: &str) {
    let declarations = format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
         [users.alice]\nrecipient = \"{alice}\"\n\n\
         [profiles.default]\n\
         DB_PASSWORD = {{ type = \"password\", generate = {{ length = 40 }} }}\n\
         WG_KEY = {{ type = \"wireguard_private_key\", generate = {{ files = {{ WG_PUBLIC = {{ output = \"public\", secret = false }} }} }} }}\n\
         WG_PUBLIC = {{}}\n\
         DEPLOY_KEY = {{ type = \"ssh_private_key\", generate = {{ comment = \"deploy\", files = {{ DEPLOY_PUBLIC = {{ output = \"public\", secret = false }} }} }} }}\n\
         DEPLOY_PUBLIC = {{}}\n\
         {extra}",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
}

const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

#[test]
fn a_declaration_file_mints_typed_values_without_nix() {
    if !installed("wg") {
        return;
    }
    let fixture = Fixture::new();
    declared(&fixture, "");
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix writes the policy the declaration file implies");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    fixture
        .run_env(&["generate", "alice"], None, &[NO_NIX])
        .expect_success("minting every declared value without nix");

    let password = fixture.value(ALICE_FILE, "db_password");
    assert_eq!(password.len(), 40);
    let wg = fixture.value(ALICE_FILE, "wg_key");
    assert_eq!(
        piped("wg", &["pubkey"], wg.as_bytes()).trim_end(),
        fixture.public_value(&public_path("wg_public"))
    );
    let deploy = fixture.value(ALICE_FILE, "deploy_key");
    let file = private_file(&fixture, "deploy_key", &deploy);
    let derived = harness::confined("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        derived.status.success(),
        "ssh-keygen could not read the stored private key: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
    assert_eq!(
        key_of(&String::from_utf8(derived.stdout).unwrap()),
        key_of(&fixture.public_value(&public_path("deploy_public")))
    );
    fixture.git(&["add", "-A"]);
    fixture
        .run_env(&["check"], None, &[NO_NIX])
        .expect_success("check over the minted declarations");
}

#[test]
fn native_fragments_mint_a_command_and_an_identity_without_nix() {
    if !harness::envelope_or_skip() {
        return;
    }
    let fixture = Fixture::new();
    declared(
        &fixture,
        "STAMP = { type = \"command\", generate = { command = \"date +%s\" } }\n\
         TLS = { type = \"x509_identity\", generate = { san = [\"dns:example.org\"], files = { CERT = { output = \"certificate\", secret = false } } } }\n\
         CERT = {}\n",
    );
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    fixture
        .run_env(&["generate", "alice", "stamp"], None, &[NO_NIX])
        .expect_success("a shell command with the machine's date");
    assert!(fixture.value(ALICE_FILE, "stamp").parse::<u64>().is_ok());
    if !installed("openssl") {
        return;
    }
    fixture
        .run_env(&["generate", "alice", "tls"], None, &[NO_NIX])
        .expect_success("an identity with the machine's openssl");
    let definition = fixture.repo.join("state/safix/definitions/alice/tls");
    assert_eq!(
        std::fs::read_to_string(definition).unwrap(),
        "safix-definition-v2 ed4fd844e263cf11efa90bee54eb4b55ae935bdeacb9a534a4e49f30ea569458\n"
    );
    let certificate = fixture.public_value(&public_path("cert"));
    let shown = piped(
        "openssl",
        &["x509", "-noout", "-ext", "subjectAltName"],
        certificate.as_bytes(),
    );
    assert!(shown.contains("DNS:example.org"));
}

#[cfg(target_os = "macos")]
#[test]
fn native_fragments_refuse_system_libressl_before_any_mint() {
    if !harness::envelope_or_skip() {
        return;
    }
    let version = harness::confined("/usr/bin/openssl")
        .arg("version")
        .output()
        .unwrap();
    if !version.stdout.starts_with(b"LibreSSL") {
        eprintln!("the system openssl is not LibreSSL");
        return;
    }
    let fixture = Fixture::new();
    declared(
        &fixture,
        "TLS = { type = \"x509_identity\", generate = { san = [\"dns:example.org\"] } }\n",
    );
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    let head = fixture.head();
    let path = format!("/usr/bin:/bin:{}", std::env::var("PATH").unwrap());
    let refused = fixture
        .run_graphical_env(&["generate", "alice"], &[NO_NIX, ("PATH", &path)])
        .expect_refusal("LibreSSL cannot mint the declared certificate");
    assert_eq!(refused.refusal_code(), "generator_command_unavailable");
    refused.says("openssl").says("OpenSSL 3").says("tls");
    assert_eq!(fixture.head(), head);
}

#[test]
fn native_fragments_refuse_a_shell_under_home_before_minting() {
    let fixture = Fixture::new();
    declared(
        &fixture,
        "STAMP = { type = \"command\", generate = { command = \"date +%s\" } }\n",
    );
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    let head = fixture.head();
    let bin = fixture.scratch_dir("home-bin");
    let shell = bin.join("bash");
    std::fs::write(&shell, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&shell, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let refused = fixture
        .run_graphical_env(&["generate", "alice"], &[NO_NIX, ("PATH", &path)])
        .expect_refusal("a shell outside a system program directory");
    assert_eq!(refused.refusal_code(), "generator_command_unavailable");
    refused.says("bash").says("stamp");
    assert_eq!(fixture.head(), head);
}

/// `PATH` as the suite has it, less every `bwrap` on it.
///
/// A directory holding one is replaced by a directory of links to everything
/// else it holds, so the tools that share a directory with the sandbox — as
/// they do on a system profile — stay reachable.
fn without_bwrap(fixture: &Fixture) -> String {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut kept = Vec::new();
    for (index, directory) in std::env::split_paths(&path).enumerate() {
        if !directory.join("bwrap").exists() {
            kept.push(directory);
            continue;
        }
        let shadow = fixture.scratch_dir(&format!("path-without-bwrap-{index}"));
        for entry in std::fs::read_dir(&directory).unwrap().flatten() {
            if entry.file_name() != "bwrap" {
                std::os::unix::fs::symlink(entry.path(), shadow.join(entry.file_name())).unwrap();
            }
        }
        kept.push(shadow);
    }
    let joined = std::env::join_paths(&kept).unwrap();
    assert!(
        std::env::split_paths(&joined).all(|directory| !directory.join("bwrap").exists()),
        "bwrap is still on the PATH the run is given"
    );
    joined.into_string().unwrap()
}

/// A typed generator runs in process or through a pinned tool, never inside
/// the sandbox, so a run whose order holds only typed generators needs no
/// sandbox backend and, under `safix.toml`, no nix either.
#[test]
fn a_typed_run_needs_no_backend() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{alice}\"\n\n\
             [profiles.default]\n\
             TOKEN = {{ type = \"hex\", generate = {{ bytes = 16 }} }}\n\
             DEPLOY_KEY = {{ type = \"ssh_private_key\", generate = {{ comment = \"deploy\", files = {{ DEPLOY_PUBLIC = {{ output = \"public\", secret = false }} }} }} }}\n\
             DEPLOY_PUBLIC = {{}}\n",
            alice = fixture.alice,
        ),
    )
    .unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);

    let path = without_bwrap(&fixture);
    fixture
        .run_env(&["generate", "alice"], None, &[NO_NIX, ("PATH", &path)])
        .expect_success("minting typed values with neither a sandbox backend nor nix");

    let token = fixture.value(ALICE_FILE, "token");
    assert_eq!(token.len(), 32, "{token}");
    assert!(
        token
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let deploy = fixture.value(ALICE_FILE, "deploy_key");
    assert!(
        deploy.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "the deploy key is not an OpenSSH private key"
    );
    assert!(
        key_of(&fixture.public_value(&public_path("deploy_public"))).starts_with("ssh-ed25519 "),
        "the deploy key's public half was not published"
    );

    // As `get` delivers it, with no newline put back: the key ends where
    // `ssh-keygen` wrote it, and `ssh-keygen` reads it.
    let delivered = fixture
        .run_env(&["get", "alice", "deploy_key"], None, &[NO_NIX])
        .expect_success("get")
        .stdout;
    assert!(
        delivered.ends_with(b"-----END OPENSSH PRIVATE KEY-----\n"),
        "get delivered the key without the newline its last line ends in"
    );
    let file = fixture.work.join("tmp").join("delivered-deploy-key");
    std::fs::write(&file, &delivered).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let derived = harness::confined("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        derived.status.success(),
        "ssh-keygen could not read the key as get delivered it: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
}

/// RFC 7919's ffdhe2048, as `openssl genpkey -genparam` writes it.
const FFDHE2048: &str = "-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----";

/// A named group is the published group, byte for byte: there is nothing
/// random in it, so the stored value has exactly one right answer.
#[test]
fn a_named_dh_group_is_the_published_one() {
    if !installed("openssl") {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "dh",
        ALICE_FILE,
        &[],
        &typed("dhparams", &json!({ "group": "ffdhe2048" }), &json!({})),
    );
    fixture
        .run_graphical_env(
            &["generate", "alice", "dh"],
            &[("SAFIX_OPENSSL", "openssl")],
        )
        .expect_success("a named DH group");
    assert_eq!(fixture.value(ALICE_FILE, "dh").trim_end(), FFDHE2048);
}

/// An `openssl` that answers `dhparam -outform PEM <bits>` with `answer` and
/// records its arguments, so the fresh-prime path is exercised without a prime
/// search that takes minutes. Faithful to the real tool in what safix reads:
/// the argument vector `openssl dhparam` documents and a PKCS#3 PEM on
/// standard output.
fn dhparam_stub(fixture: &Fixture, answer: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let bash = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join("bash"))
        .find(|candidate| candidate.is_file())
        .expect("bash is on PATH");
    let log = fixture.work.join("tmp/openssl-argv");
    let stub = fixture.work.join("tmp/openssl");
    std::fs::write(
        &stub,
        format!(
            "#!{}\nprintf '%s\\n' \"$*\" >> '{}'\ncat <<'PEM'\n{answer}\nPEM\n",
            bash.display(),
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    (stub, log)
}

#[test]
fn a_generated_dh_group_asks_openssl_for_a_fresh_prime_of_the_declared_size() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "dh",
        ALICE_FILE,
        &[],
        &typed(
            "dhparams",
            &json!({ "group": "generated", "bits": 2048 }),
            &json!({}),
        ),
    );
    let (stub, log) = dhparam_stub(&fixture, FFDHE2048);
    fixture
        .run_graphical_env(
            &["generate", "alice", "dh"],
            &[("SAFIX_OPENSSL", stub.to_str().unwrap())],
        )
        .expect_success("a generated DH group");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "dhparam -outform PEM 2048\n"
    );
    assert_eq!(fixture.value(ALICE_FILE, "dh").trim_end(), FFDHE2048);
}

/// Parameters of another size than declared are refused and nothing is
/// committed: a tool that ignored the size would otherwise be stored.
#[test]
fn dh_parameters_of_the_wrong_size_are_refused() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "dh",
        ALICE_FILE,
        &[],
        &typed(
            "dhparams",
            &json!({ "group": "generated", "bits": 3072 }),
            &json!({}),
        ),
    );
    let (stub, _) = dhparam_stub(&fixture, FFDHE2048);
    let head = fixture.head();
    let refused = fixture
        .run_graphical_env(
            &["generate", "alice", "dh"],
            &[("SAFIX_OPENSSL", stub.to_str().unwrap())],
        )
        .expect_refusal("parameters of the wrong size");
    assert_eq!(
        refused.refusal_code(),
        "typed_generator_mismatch",
        "{}",
        refused.combined()
    );
    assert_eq!(fixture.head(), head, "a refused mint committed");
}
