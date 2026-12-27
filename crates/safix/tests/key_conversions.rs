//! `pkcs12_keystore` and `reencoded_private_key`, end to end: declared in a
//! `safix.toml`, minted with no nix, and judged by the pinned OpenSSL and by
//! Java's `keytool` reading back what was stored.
//!
//! `checks.safix-key-conversions` carries `openssl` and `keytool` and sets
//! `SAFIX_TEST_REQUIRE_TOOLS`, so nothing here passes there by skipping.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use harness::{ALICE_FILE, Fixture, Run};

const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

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

fn ready() -> bool {
    installed("openssl") && harness::envelope_or_skip()
}

/// Run `openssl` in a directory and return what it did.
fn openssl(directory: &Path, arguments: &[&str]) -> Output {
    harness::confined("openssl")
        .args(arguments)
        .current_dir(directory)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Run `openssl`, which must succeed, and return its standard output.
fn shown(directory: &Path, arguments: &[&str]) -> String {
    let output = openssl(directory, arguments);
    assert!(
        output.status.success(),
        "openssl {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

const RSA: &[&str] = &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"];
const EC: &[&str] = &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
const ED25519: &[&str] = &["-algorithm", "ED25519"];

/// A certificate authority two deep, in a directory of the fixture's tmpfs.
struct Authority {
    at: PathBuf,
}

impl Authority {
    fn new(fixture: &Fixture) -> Self {
        let at = fixture.scratch_dir("authority");
        let this = Self { at };
        this.key("root", EC);
        shown(
            &this.at,
            &[
                "req",
                "-new",
                "-x509",
                "-key",
                "root.key",
                "-subj",
                "/CN=root",
                "-days",
                "30",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-out",
                "root.crt",
            ],
        );
        this.issued("inter", "root", EC, true);
        this
    }

    fn key(&self, name: &str, algorithm: &[&str]) {
        let out = format!("{name}.key");
        let mut arguments = vec!["genpkey", "-quiet", "-out", &out];
        arguments.extend(algorithm);
        shown(&self.at, &arguments);
    }

    fn issued(&self, name: &str, issuer: &str, algorithm: &[&str], authority: bool) {
        self.key(name, algorithm);
        std::fs::write(
            self.at.join("ext"),
            format!(
                "basicConstraints=critical,CA:{}\n",
                if authority { "TRUE" } else { "FALSE" }
            ),
        )
        .unwrap();
        let file = |suffix: &str| format!("{name}.{suffix}");
        shown(
            &self.at,
            &[
                "req",
                "-new",
                "-key",
                &file("key"),
                "-subj",
                &format!("/CN={name}"),
                "-out",
                &file("csr"),
            ],
        );
        shown(
            &self.at,
            &[
                "x509",
                "-req",
                "-in",
                &file("csr"),
                "-CA",
                &format!("{issuer}.crt"),
                "-CAkey",
                &format!("{issuer}.key"),
                "-days",
                "20",
                "-extfile",
                "ext",
                "-out",
                &file("crt"),
            ],
        );
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.at.join(name)).unwrap()
    }
}

/// Declare entries of alice's in a `safix.toml` and commit the policy.
fn declared(fixture: &Fixture, entries: &str) {
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{}\"\n\n[profiles.default]\n{entries}",
            fixture.alice
        ),
    )
    .unwrap();
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "declare"]);
}

fn set(fixture: &Fixture, entry: &str, value: &str) {
    fixture
        .run_env(&["set", "alice", entry], Some(value), &[NO_NIX])
        .expect_success("set");
}

fn generate(fixture: &Fixture, entry: &str) -> Run {
    fixture.run_graphical_env(&["generate", "alice", entry], &[NO_NIX])
}

/// A mint that must be refused with this code, having written nothing and
/// having repeated nothing of the values it was given.
fn refused(fixture: &Fixture, entry: &str, code: &str, says: &[&str], silent: &[&str]) {
    let head = fixture.head();
    let run = generate(fixture, entry).expect_refusal(entry);
    assert_eq!(run.refusal_code(), code, "{}", run.combined());
    // The graphical reporter wraps, so phrases are looked for unwrapped.
    let said = run
        .combined()
        .split_whitespace()
        .filter(|word| *word != "│")
        .collect::<Vec<_>>()
        .join(" ");
    for phrase in says {
        assert!(said.contains(phrase), "{phrase:?} is not in: {said}");
    }
    for value in silent {
        for line in value.lines().filter(|line| line.len() > 5) {
            assert!(!said.contains(line), "a refusal quotes a value: {said}");
        }
    }
    assert_eq!(fixture.head(), head, "a refused mint committed");
    assert!(
        fixture
            .run_env(&["get", "alice", entry], None, &[NO_NIX])
            .code
            != Some(0),
        "a refused mint left a value"
    );
}

/// The stored keystore, decoded into a file.
fn stored(fixture: &Fixture, entry: &str) -> PathBuf {
    let base64 = fixture.exact_value(ALICE_FILE, entry);
    assert!(!base64.contains('\n'), "the base64 is not one line");
    let text = fixture.work.join("tmp").join(format!("{entry}.b64"));
    std::fs::write(&text, &base64).unwrap();
    let archive = harness::confined("base64")
        .arg("-d")
        .arg(&text)
        .output()
        .unwrap();
    assert!(archive.status.success());
    let path = fixture.work.join("tmp").join(format!("{entry}.p12"));
    std::fs::write(&path, archive.stdout).unwrap();
    path
}

/// The PEM blocks of a text, without what surrounds them.
fn blocks(text: &str) -> String {
    let mut inside = false;
    let mut kept = String::new();
    for line in text.lines() {
        inside |= line.starts_with("-----BEGIN ");
        if inside {
            kept.push_str(line);
            kept.push('\n');
        }
        inside &= !line.starts_with("-----END ");
    }
    kept
}

const STORE: &str = "KEY = {}\nCERT = {}\nCHAIN = {}\nPW = {}\n\
    STORE = { type = \"pkcs12_keystore\", generate = { key = \"KEY\", certificate = \"CERT\", chain = \"CHAIN\", password = \"PW\", friendly_name = \"nifi\" } }\n";

/// Write a password where `openssl` reads it as a file's first line.
fn password_file(fixture: &Fixture, password: &str) -> String {
    let path = fixture.work.join("tmp").join("password");
    std::fs::write(&path, password).unwrap();
    format!("file:{}", path.display())
}

#[test]
fn a_keystore_holds_the_key_the_certificate_and_the_chain_it_was_given() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(&fixture, STORE);
    let chain = format!(
        "{}{}",
        authority.read("inter.crt"),
        authority.read("root.crt")
    );
    set(&fixture, "chain", &chain);

    // Each password would mean something else in an argument.
    for (name, algorithm, password) in [
        ("rsa", RSA, "pass:word"),
        ("ec", EC, " -two words "),
        ("ed", ED25519, "pässwörd-€"),
    ] {
        authority.issued(name, "inter", algorithm, false);
        let key = authority.read(&format!("{name}.key"));
        let certificate = authority.read(&format!("{name}.crt"));
        set(&fixture, "key", &key);
        set(&fixture, "cert", &certificate);
        set(&fixture, "pw", password);
        let run = fixture
            .run_env(
                &["generate", "--regenerate", "alice", "store"],
                None,
                &[NO_NIX],
            )
            .expect_success(name);
        assert!(
            !run.combined().contains(password),
            "the password was printed"
        );

        let archive = stored(&fixture, "store");
        let archive = archive.to_str().unwrap();
        let from = password_file(&fixture, password);
        let open = |select: &[&str]| {
            let mut arguments = vec!["pkcs12", "-in", archive, "-passin", &from];
            arguments.extend(select);
            shown(&authority.at, &arguments)
        };
        assert_eq!(blocks(&open(&["-nocerts", "-noenc"])), key, "{name}");
        assert_eq!(
            blocks(&open(&["-clcerts", "-nokeys"])),
            certificate,
            "{name}"
        );
        assert_eq!(blocks(&open(&["-cacerts", "-nokeys"])), chain, "{name}");
        assert!(open(&["-clcerts", "-nokeys"]).contains("friendlyName: nifi"));

        // The one profile, as OpenSSL describes the file.
        let described = openssl(
            &authority.at,
            &[
                "pkcs12", "-in", archive, "-passin", &from, "-info", "-noout",
            ],
        );
        let described = String::from_utf8(described.stderr).unwrap();
        let encryption = "PBES2, PBKDF2, AES-256-CBC, Iteration 200000, PRF hmacWithSHA256";
        assert!(
            described.contains("MAC: sha256, Iteration 200000"),
            "{described}"
        );
        assert_eq!(described.matches(encryption).count(), 2, "{described}");
        assert_eq!(described.matches("Iteration").count(), 3, "{described}");

        assert!(
            !openssl(
                &authority.at,
                &["pkcs12", "-in", archive, "-passin", "pass:other", "-noout"]
            )
            .status
            .success(),
            "the keystore opens with another password"
        );
    }
}

/// Java is the reader the type is for. It takes no password outside printable
/// ASCII for this encryption, which the reference says.
#[test]
fn java_reads_the_keystore() {
    if !ready() || !installed("keytool") {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(&fixture, STORE);
    authority.issued("rsa", "inter", RSA, false);
    set(&fixture, "key", &authority.read("rsa.key"));
    set(&fixture, "cert", &authority.read("rsa.crt"));
    set(&fixture, "chain", &authority.read("inter.crt"));
    let keytool = |password: &str| {
        set(&fixture, "pw", password);
        fixture
            .run_env(
                &["generate", "--regenerate", "alice", "store"],
                None,
                &[NO_NIX],
            )
            .expect_success("a keystore for java");
        let archive = stored(&fixture, "store");
        password_file(&fixture, password);
        harness::confined("keytool")
            .args([
                "-J-Dfile.encoding=UTF-8",
                "-list",
                "-v",
                "-storetype",
                "PKCS12",
            ])
            .arg("-keystore")
            .arg(&archive)
            .arg("-storepass:file")
            .arg(fixture.work.join("tmp").join("password"))
            .output()
            .unwrap()
    };
    let read = keytool("-pass:two words");
    let said = String::from_utf8_lossy(&read.stdout).into_owned();
    assert!(read.status.success(), "{said}");
    for expected in [
        "Alias name: nifi",
        "Entry type: PrivateKeyEntry",
        "Certificate chain length: 2",
        "Owner: CN=rsa",
        "Owner: CN=inter",
    ] {
        assert!(said.contains(expected), "{expected} is not in:\n{said}");
    }
    assert!(
        !keytool("pässwörd").status.success(),
        "java now reads a password outside ASCII; the reference says it does not"
    );
}

#[test]
fn a_keystore_without_a_chain_and_with_an_empty_password_is_asked_for_by_name() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(
        &fixture,
        "KEY = {}\nCERT = {}\n\
         STORE = { type = \"pkcs12_keystore\", generate = { key = \"KEY\", certificate = \"CERT\", empty_password = true } }\n",
    );
    authority.issued("ec", "inter", EC, false);
    // As `openssl ecparam -genkey` writes a key, curve first.
    let curve = shown(&authority.at, &["ecparam", "-name", "prime256v1"]);
    let sec1 = shown(&authority.at, &["pkey", "-in", "ec.key", "-traditional"]);
    set(&fixture, "key", &format!("{curve}{sec1}"));
    set(&fixture, "cert", &authority.read("ec.crt"));
    generate(&fixture, "store").expect_success("an open keystore");
    let archive = stored(&fixture, "store");
    let archive = archive.to_str().unwrap();
    let opened = shown(
        &authority.at,
        &["pkcs12", "-in", archive, "-passin", "pass:", "-noenc"],
    );
    assert_eq!(
        blocks(&opened),
        format!("{}{}", authority.read("ec.crt"), authority.read("ec.key"))
    );
}

/// A `binary` entry is a file of its own, so the keystore is stored as it is,
/// which is what a machine installs for a Java service.
#[test]
fn a_binary_entry_holds_the_keystore_itself() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(
        &fixture,
        "KEY = {}\nCERT = {}\nPW = { type = \"password\", generate = true }\n\
         STORE = { format = \"binary\", type = \"pkcs12_keystore\", generate = { key = \"KEY\", certificate = \"CERT\", password = \"PW\" } }\n",
    );
    authority.issued("ec", "inter", EC, false);
    set(&fixture, "key", &authority.read("ec.key"));
    set(&fixture, "cert", &authority.read("ec.crt"));
    fixture
        .run_env(&["generate", "alice"], None, &[NO_NIX])
        .expect_success("a password and the keystore under it");
    let delivered = fixture
        .run_env(&["get", "alice", "store"], None, &[NO_NIX])
        .expect_success("get");
    let path = fixture.work.join("tmp").join("raw.p12");
    std::fs::write(&path, &delivered.stdout).unwrap();
    let from = password_file(&fixture, &fixture.value(ALICE_FILE, "pw"));
    let opened = shown(
        &authority.at,
        &[
            "pkcs12",
            "-in",
            path.to_str().unwrap(),
            "-passin",
            &from,
            "-noenc",
        ],
    );
    assert!(opened.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn each_source_a_keystore_cannot_use_is_refused_by_name() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(&fixture, STORE);
    authority.issued("leaf", "inter", EC, false);
    authority.issued("other", "inter", EC, false);
    let key = authority.read("leaf.key");
    let certificate = authority.read("leaf.crt");
    let inter = authority.read("inter.crt");
    let root = authority.read("root.crt");
    let password = "CANARY-password";
    set(&fixture, "key", &key);
    set(&fixture, "cert", &certificate);
    set(&fixture, "chain", &format!("{inter}{root}"));
    set(&fixture, "pw", password);
    let source = "generator_source_refused";

    // One source replaced at a time, and put back.
    let wrong = |entry: &str, value: &str, right: &str, code: &str, says: &[&str]| {
        set(&fixture, entry, value);
        refused(&fixture, "store", code, says, &[value, &key, password]);
        set(&fixture, entry, right);
    };

    wrong(
        "cert",
        &authority.read("other.crt"),
        &certificate,
        source,
        &[
            "'cert' as its certificate",
            "certifies another key than 'key'",
        ],
    );
    wrong(
        "cert",
        &format!("{certificate}{inter}"),
        &certificate,
        source,
        &["more than one certificate", "named by `chain`"],
    );
    wrong(
        "cert",
        &format!("{certificate}{key}"),
        &certificate,
        source,
        &["private key among the certificates"],
    );
    let chain = format!("{inter}{root}");
    wrong(
        "chain",
        &format!("{root}{inter}"),
        &chain,
        source,
        &["certificate 1 of it did not issue the certificate"],
    );
    wrong(
        "chain",
        &format!("{certificate}{inter}"),
        &chain,
        source,
        &[
            "certificate 1 of it did not issue",
            "without the certificate itself",
        ],
    );
    wrong(
        "chain",
        &format!("{inter}{inter}"),
        &chain,
        source,
        &["certificate 2 of it did not issue certificate 1"],
    );
    wrong(
        "chain",
        &format!("{inter}{}", authority.read("inter.key")),
        &chain,
        source,
        &["'chain' as its chain", "private key among the certificates"],
    );
    wrong(
        "chain",
        "\n",
        &chain,
        source,
        &["holds no certificate", "leave `chain` out"],
    );
    wrong(
        "chain",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        &chain,
        source,
        &["cannot read certificate 1"],
    );
    wrong(
        "pw",
        "CANARY-word\n",
        password,
        source,
        &["line break", "printf"],
    );
    wrong(
        "pw",
        &"x".repeat(1024),
        password,
        source,
        &["longer than 1023 bytes"],
    );

    let encrypted = shown(
        &authority.at,
        &[
            "pkey",
            "-in",
            "leaf.key",
            "-aes256",
            "-passout",
            "pass:canary",
        ],
    );
    wrong(
        "key",
        &encrypted,
        &key,
        source,
        &["'key' as its key", "encrypted private key"],
    );
    let legacy = shown(
        &authority.at,
        &[
            "pkey",
            "-in",
            "leaf.key",
            "-traditional",
            "-aes256",
            "-passout",
            "pass:canary",
        ],
    );
    assert!(legacy.contains("Proc-Type"));
    wrong("key", &legacy, &key, source, &["encrypted private key"]);
    wrong(
        "key",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        &key,
        source,
        &["OpenSSL cannot read it"],
    );
    wrong(
        "key",
        "CANARY no key at all",
        &key,
        source,
        &["holds no PEM private key"],
    );
    authority.key("x448", &["-algorithm", "X448"]);
    wrong(
        "key",
        &authority.read("x448.key"),
        &key,
        source,
        &["not supported"],
    );

    // A keystore safix wrote is no more a source than one it did not.
    generate(&fixture, "store").expect_success("the sources as they were");
    let archive = fixture.exact_value(ALICE_FILE, "store");
    let head = fixture.head();
    for entry in ["key", "cert", "chain"] {
        set(&fixture, entry, &archive);
        let run = fixture
            .run_graphical_env(&["generate", "--regenerate", "alice", "store"], &[NO_NIX])
            .expect_refusal("a PKCS#12 source");
        assert_eq!(
            run.refusal_code(),
            "pkcs12_not_imported",
            "{}",
            run.combined()
        );
        run.says("openssl pkcs12 -in <file> -nocerts -noenc")
            .silent_about(&archive);
        assert_eq!(fixture.exact_value(ALICE_FILE, "store"), archive);
        set(
            &fixture,
            entry,
            match entry {
                "key" => &key,
                "cert" => &certificate,
                _ => &chain,
            },
        );
    }
    assert_ne!(fixture.head(), head, "the sources were written");
}

#[test]
fn a_reencoded_key_is_the_same_key_and_goes_both_ways() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let at = fixture.scratch_dir("keys");
    declared(
        &fixture,
        "RSA = { type = \"rsa_private_key\", generate = true }\n\
         RSA_PKCS8 = { type = \"reencoded_private_key\", generate = { key = \"RSA\", format = \"pkcs8\" } }\n\
         RSA_PKCS1 = { type = \"reencoded_private_key\", generate = { key = \"RSA_PKCS8\", format = \"pkcs1\" } }\n\
         EC = {}\n\
         EC_PKCS8 = { type = \"reencoded_private_key\", generate = { key = \"EC\", format = \"pkcs8\" } }\n\
         EC_SEC1 = { type = \"reencoded_private_key\", generate = { key = \"EC_PKCS8\", format = \"sec1\" } }\n",
    );
    let mut genpkey = vec!["genpkey", "-quiet"];
    genpkey.extend(EC);
    std::fs::write(at.join("ec.key"), shown(&at, &genpkey)).unwrap();
    let sec1 = shown(&at, &["pkey", "-in", "ec.key", "-traditional"]);
    set(&fixture, "ec", &sec1);
    fixture
        .run_env(&["generate", "alice"], None, &[NO_NIX])
        .expect_success("every key and its other forms");

    let held = |entry: &str| fixture.exact_value(ALICE_FILE, entry);
    for (entry, opening) in [
        ("rsa_pkcs8", "-----BEGIN PRIVATE KEY-----\n"),
        ("rsa_pkcs1", "-----BEGIN RSA PRIVATE KEY-----\n"),
        ("ec_pkcs8", "-----BEGIN PRIVATE KEY-----\n"),
        ("ec_sec1", "-----BEGIN EC PRIVATE KEY-----\n"),
    ] {
        assert!(held(entry).starts_with(opening), "{entry}");
    }
    assert_eq!(held("ec_sec1"), sec1);
    // `ssh-keygen` wrapped the first at another width, so the body is compared.
    let body =
        |text: String| -> String { text.lines().filter(|line| !line.starts_with('-')).collect() };
    assert_eq!(body(held("rsa_pkcs1")), body(held("rsa")));
}

#[test]
fn a_key_with_no_such_form_is_refused_by_its_algorithm() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(
        &fixture,
        "KEY = {}\n\
         TO_PKCS1 = { type = \"reencoded_private_key\", generate = { key = \"KEY\", format = \"pkcs1\" } }\n\
         TO_SEC1 = { type = \"reencoded_private_key\", generate = { key = \"KEY\", format = \"sec1\" } }\n\
         TO_PKCS8 = { type = \"reencoded_private_key\", generate = { key = \"KEY\", format = \"pkcs8\" } }\n",
    );
    for (algorithm, entry, says) in [
        (EC, "to_pkcs1", "it is an EC key"),
        (RSA, "to_sec1", "it is an RSA key"),
        (ED25519, "to_pkcs8", "it is an Ed25519 key"),
        (ED25519, "to_pkcs1", "it is an Ed25519 key"),
    ] {
        authority.key("one", algorithm);
        let key = authority.read("one.key");
        set(&fixture, "key", &key);
        refused(
            &fixture,
            entry,
            "generator_source_refused",
            &[says],
            &[&key],
        );
    }
}

/// A source written after the conversion is reported, and regenerating it
/// clears the report; regenerating the source carries the conversion along.
#[test]
fn a_conversion_goes_stale_with_its_source_and_follows_a_rotation() {
    if !ready() {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(
        &fixture,
        "KEY = {}\nCERT = {}\nPW = { type = \"password\", generate = true }\n\
         STORE = { type = \"pkcs12_keystore\", generate = { key = \"KEY\", certificate = \"CERT\", password = \"PW\" } }\n",
    );
    authority.issued("one", "inter", EC, false);
    authority.issued("two", "inter", EC, false);
    set(&fixture, "key", &authority.read("one.key"));
    set(&fixture, "cert", &authority.read("one.crt"));
    fixture
        .run_env(&["generate", "alice"], None, &[NO_NIX])
        .expect_success("the first keystore");
    let first = fixture.exact_value(ALICE_FILE, "store");
    fixture
        .run_env(&["check"], None, &[NO_NIX])
        .expect_success("a fresh keystore");

    // Stamps are whole seconds, and a write in the same one is not later.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    set(&fixture, "key", &authority.read("two.key"));
    set(&fixture, "cert", &authority.read("two.crt"));
    let reported = fixture.run_graphical_env(&["check"], &[NO_NIX]);
    assert_ne!(reported.code, Some(0));
    assert!(
        reported
            .combined()
            .contains("derived from 'key', and 'key' has been written since"),
        "{}",
        reported.combined()
    );

    std::thread::sleep(std::time::Duration::from_millis(1100));
    fixture
        .run_env(
            &["generate", "--regenerate", "--yes", "alice", "pw"],
            None,
            &[NO_NIX],
        )
        .expect_success("a new password and the keystore under it");
    assert_ne!(fixture.exact_value(ALICE_FILE, "store"), first);
    fixture
        .run_env(&["check"], None, &[NO_NIX])
        .expect_success("a renewed keystore");
}

/// Without a sandbox nothing is minted, not even what comes first in the
/// order, and the refusal says which program is missing.
#[test]
fn a_conversion_never_runs_outside_the_sandbox() {
    if !cfg!(target_os = "linux") || !installed("openssl") {
        return;
    }
    let fixture = Fixture::new();
    declared(
        &fixture,
        "KEY = { type = \"rsa_private_key\", generate = true }\n\
         PKCS8 = { type = \"reencoded_private_key\", generate = { key = \"KEY\", format = \"pkcs8\" } }\n",
    );
    let head = fixture.head();
    let run = fixture
        .run_graphical_env(
            &["generate", "alice"],
            &[NO_NIX, ("SAFIX_BWRAP", "/nonexistent/bwrap")],
        )
        .expect_refusal("a run with no sandbox");
    assert_eq!(
        run.refusal_code(),
        "sandbox_unavailable",
        "{}",
        run.combined()
    );
    run.says("SAFIX_BWRAP");
    let run = fixture
        .run_graphical_env(
            &["generate", "alice"],
            &[NO_NIX, ("SAFIX_OPENSSL", "/nonexistent/openssl")],
        )
        .expect_refusal("a run with no openssl");
    assert_eq!(
        run.refusal_code(),
        "generator_tool_failed",
        "{}",
        run.combined()
    );
    run.says("SAFIX_OPENSSL");
    assert_eq!(fixture.head(), head, "a refused run committed");
}

/// The arguments and environment OpenSSL is started with hold no value, read
/// off a stand-in that records both and then runs the real program.
#[test]
fn no_value_is_in_an_argument_or_the_environment() {
    if !ready() || !cfg!(target_os = "linux") {
        return;
    }
    let fixture = Fixture::new();
    let authority = Authority::new(&fixture);
    declared(&fixture, STORE);
    authority.issued("leaf", "inter", EC, false);
    let key = authority.read("leaf.key");
    set(&fixture, "key", &key);
    set(&fixture, "cert", &authority.read("leaf.crt"));
    set(&fixture, "chain", &authority.read("inter.crt"));
    set(&fixture, "pw", "CANARY-password");
    let find = |tool: &str| {
        std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|directory| directory.join(tool))
            .find(|path| path.is_file())
            .unwrap()
    };
    let log = fixture.work.join("tmp").join("spawned");
    let recorder = fixture.work.join("tmp").join("bwrap");
    std::fs::write(
        &recorder,
        format!(
            "#!{bash}\n{{ printf '%s\\n' \"$@\"; {env}; }} >> '{log}'\nexec {bwrap} \"$@\"\n",
            bash = find("bash").display(),
            env = find("env").display(),
            bwrap = find("bwrap").display(),
            log = log.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &recorder,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    fixture
        .run_env(
            &["generate", "alice", "store"],
            None,
            &[NO_NIX, ("SAFIX_BWRAP", recorder.to_str().unwrap())],
        )
        .expect_success("a recorded run");
    let spawned = std::fs::read_to_string(&log).unwrap();
    assert!(spawned.contains("-passout\nfile:"), "{spawned}");
    assert!(!spawned.contains("CANARY"), "{spawned}");
    assert!(!spawned.contains(key.lines().nth(1).unwrap()), "{spawned}");
    assert!(!spawned.contains("SOPS_AGE"), "{spawned}");
}
