//! From a repository holding only `.env` and a person holding no identity to
//! a process running with the values, in three commands.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::Fixture;

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

fn empty_project() -> Fixture {
    let fixture = Fixture::new();
    fixture.write(
        "safix.toml",
        &format!(
            "[project]\nname = 'demo'\nrevision = '1.0'\n[users.alice]\nrecipient = {:?}\n\n[profiles.default] # keep this\n",
            fixture.alice
        ),
    );
    fixture.git(&["add", "safix.toml"]);
    fixture.git(&["commit", "-qm", "declare alice"]);
    fixture
}

#[test]
fn add_stores_once_and_refuses_a_second_value() {
    let f = empty_project();
    let before = f.git(&["rev-parse", "HEAD"]);
    let args = ["add", "alice", "API_TOKEN"];
    f.run_env(&args, Some("first\nsecond"), &[NO_NIX])
        .expect_success("add")
        .silent_about("first");
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), before);
    assert!(f.read("safix.toml").contains("# keep this"));
    f.run_env(&args, Some("replacement"), &[NO_NIX])
        .expect_refusal("already declared")
        .says("safix set");
    let got = f.run_env(&["get", "alice", "api_token"], None, &[NO_NIX]);
    assert_eq!(got.expect_success("get").stdout, b"first\nsecond");
    assert_eq!(f.status(), "");
}

#[test]
fn add_rolls_back_a_refused_commit_and_an_empty_pipe() {
    use std::os::unix::fs::PermissionsExt;

    let f = empty_project();
    let before = f.git(&["rev-parse", "HEAD"]);
    let file = f.repo.join("safix.toml");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let args = ["add", "alice", "api_token"];
    f.run_env(&args, Some(""), &[NO_NIX])
        .expect_refusal("empty pipe");
    assert_eq!(f.status(), "");
    f.write(".git/hooks/pre-commit", "#!/bin/sh\nexit 1\n");
    std::fs::set_permissions(
        f.repo.join(".git/hooks/pre-commit"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    f.run_env(&args, Some("rejected"), &[NO_NIX])
        .expect_refusal("commit refused")
        .says("commit");
    assert_eq!(f.git(&["rev-parse", "HEAD"]), before);
    assert_eq!(f.status(), "");
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o640);
}

#[test]
fn add_never_commits_a_declaration_without_an_ignored_value() {
    let f = empty_project();
    f.write(".gitignore", "*.yaml\n");
    f.git(&["add", ".gitignore"]);
    f.git(&["commit", "-qm", "ignore new YAML files"]);
    let before = f.head();
    let status = f.git(&["status", "--porcelain", "--ignored", "-uall"]);
    f.run_env(&["add", "alice", "token", "--type", "hex"], None, &[NO_NIX])
        .expect_refusal("ignored ciphertext");
    assert_eq!(f.head(), before);
    assert_eq!(f.git(&["status", "--porcelain", "--ignored", "-uall"]), status);
}

#[test]
fn add_preserves_an_edit_made_during_encryption() {
    use std::os::unix::fs::PermissionsExt;

    let f = empty_project();
    let before = f.head();
    let original = f.read("safix.toml");
    let sops = f.scratch("editing-sops");
    std::fs::write(
        &sops,
        format!(
            "#!/bin/sh\nset -e\nif [ ! -e \"$0.done\" ]; then\n  echo '# concurrent edit' >> '{}'\n  : > \"$0.done\"\nfi\nexec '{}' \"$@\"\n",
            f.repo.join("safix.toml").display(),
            harness::real_sops()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o700)).unwrap();
    f.run_env(
        &["add", "alice", "token", "--type", "hex"],
        None,
        &[NO_NIX, ("SAFIX_SOPS", sops.to_str().unwrap())],
    )
    .expect_refusal("concurrent edit")
    .says("commit tracked changes");
    assert_eq!(f.read("safix.toml"), format!("{original}# concurrent edit\n"));
    assert_eq!(f.head(), before);
    assert_eq!(f.status().trim(), "M safix.toml");
}

#[test]
fn add_preserves_comments_in_inline_and_dotted_profiles() {
    for profile in [
        "profiles = { default = { old = {} } } # keep\r\n",
        "profiles.default.old = {} # keep\r\n",
    ] {
        let f = empty_project();
        let original = f.read("safix.toml");
        let (header, _) = original.split_once("[profiles.default]").unwrap();
        f.write("safix.toml", &format!("{profile}{header}"));
        f.git(&["commit", "-qam", "use another layout"]);
        let args = [
            "add",
            "new",
            "--description",
            "quotes \" and #",
            "--no-value",
        ];
        f.run_env(&args, None, &[NO_NIX]).expect_success("declare");
        let after = f.read("safix.toml");
        assert!(after.contains("# keep\r\n"));
        assert!(after.ends_with(header));
        let list = f.run_env(&["list", "alice"], None, &[NO_NIX]);
        list.expect_success("list").says("new").says("old");
    }
}

#[test]
fn add_combines_generation_grants_rotation_and_profile() {
    let f = empty_project();
    let text = format!(
        "{}\n[users.bob]\nrecipient = {:?}\n[rotation.weekly]\nevery = '7d'\n\
         [machines.web]\npending = true\n[profiles.production]\n",
        f.read("safix.toml"),
        f.bob
    );
    f.write("safix.toml", &text);
    f.git(&["commit", "-qam", "declare readers"]);
    let args = [
        "add",
        "alice",
        "SECRET",
        "--type",
        "hex",
        "--option",
        "bytes=13",
        "--share-with",
        "bob",
        "--machine",
        "web",
        "--rotation",
        "weekly",
        "--expires",
        "9999-12-31",
        "--description",
        "sample",
        "--profile",
        "production",
    ];
    f.run_env(&args, None, &[NO_NIX]).expect_success("generate");
    let read = |user| {
        f.run_env(
            &["--profile", "production", "get", user, "secret"],
            None,
            &[NO_NIX],
        )
        .expect_success("read the grant")
        .stdout
    };
    let value = read("alice");
    assert_eq!(value.len(), 26);
    assert!(read("bob").eq(&value));
    f.run_env(&["--profile", "production", "list", "alice"], None, &[NO_NIX])
        .expect_success("external deadline")
        .says("expires 9999-12-31");
    f.run_env(&["get", "alice", "secret"], None, &[NO_NIX])
        .expect_refusal("not in default");
}

#[test]
fn add_preserves_a_past_issuer_deadline() {
    let f = empty_project();
    f.run_env(
        &["add", "alice", "token", "--expires", "2000-02-29"],
        Some("canary"),
        &[NO_NIX],
    )
    .expect_success("record the issuer date");
    f.run_env(&["check"], None, &[NO_NIX])
        .expect_refusal("expired")
        .says("expired on 2000-02-29 UTC");
}

#[test]
fn add_refuses_invalid_settings_without_accepting_a_value() {
    let f = empty_project();
    let before = f.head();
    for extra in [
        &["--rotation", "unknown"][..],
        &["--expires", "2100-02-29"],
        &["--expires", "tomorrow"],
        &["--machine", "alice"],
        &["--share-with", "unknown"],
        &["--type", "hex", "--option", "bytes=0"],
        &["--public", "pub"],
        &["--type", "age_identity", "--public", "secret"],
        &[
            "--type", "hex", "--option", "bytes=1", "--option", "bytes=2",
        ],
        &["--profile", "unknown"],
        &["extra-argument"],
    ] {
        let mut args = vec!["add", "alice", "secret"];
        args.extend_from_slice(extra);
        let run = f.run_env(&args, Some("canary"), &[NO_NIX]);
        if extra.first() == Some(&"--expires") {
            run.says("YYYY-MM-DD");
        }
        run.expect_refusal("invalid declaration")
            .silent_about("canary")
            .silent_about("extra-argument")
            .silent_about("no value read");
        assert_eq!(f.head(), before);
        assert_eq!(f.status(), "");
    }
}

#[test]
fn add_supports_each_generator_and_its_public_output() {
    let f = empty_project();
    for kind in safix_core::model::TypedKind::ALL {
        let ty = kind.as_str();
        let name = format!("demo_{ty}");
        let mut args = vec!["add", "alice", &name, "--type", ty];
        if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
            args.push(safix_core::staging::ACKNOWLEDGEMENT);
        }
        let public = format!("{name}_pub");
        match ty {
            "command" => args.extend(["--option", "command=head -c 24 /dev/urandom | base64"]),
            "rsa_private_key" => args.extend(["--option", "bits=2048", "--public", &public]),
            "openpgp_private_key" => {
                args.extend(["--option", "user_id=alice", "--public", &public]);
            }
            "ssh_private_key" | "wireguard_private_key" | "jwk_private_key" | "age_identity" => {
                args.extend(["--public", &public]);
            }
            "x509_identity" => args.extend([
                "--option",
                "san=dns:web.example.invalid,ip:127.0.0.1",
                "--public",
                &public,
            ]),
            "pkcs12_keystore" => args.extend([
                "--option",
                "key=demo_rsa_private_key",
                "--option",
                "certificate=demo_cert",
                "--option",
                "empty_password=true",
            ]),
            "reencoded_private_key" => args.extend([
                "--option",
                "key=demo_rsa_private_key",
                "--option",
                "format=pkcs8",
            ]),
            _ => {}
        }
        if ty == "pkcs12_keystore" {
            f.run_program("bash", &["-eo", "pipefail", "-c", r#""$1" get alice demo_rsa_private_key | openssl req -new -x509 -key /dev/stdin -subj /CN=alice | "$1" add alice demo_cert"#, "bash", harness::safix()], None, &[NO_NIX]).expect_success("make a certificate for the generated key");
        }
        if (kind.needs_envelope() || kind.converts()) && !harness::envelope_or_skip() {
            args.push("--no-value");
        }
        f.run_env(&args, None, &[NO_NIX]).expect_success(ty);
        if !args.contains(&"--no-value") {
            let value = f.run_env(&["get", "alice", &name], None, &[NO_NIX]);
            assert!(value.succeeded() && !value.stdout.is_empty(), "{ty}");
            if ty == "pkcs12_keystore" {
                f.run_program("bash", &["-eo", "pipefail", "-c", r#""$1" get alice demo_pkcs12_keystore | base64 -d | openssl pkcs12 -passin pass: -noout"#, "bash", harness::safix()], None, &[NO_NIX]).expect_success("open the stored archive");
            }
            if ty == "command" {
                assert_eq!(value.stdout.trim_ascii().len(), 32);
            }
            if args.contains(&"--public") {
                let companion = f.run_env(&["get", "alice", &public], None, &[NO_NIX]);
                if ty == "x509_identity" {
                    assert!(companion.stdout.starts_with(b"-----BEGIN CERTIFICATE-----"));
                }
                assert!(
                    companion.succeeded() && !companion.stdout.is_empty(),
                    "{ty}"
                );
                assert!(!value.stdout.eq(&companion.stdout));
            }
        }
        assert_eq!(f.status(), "");
    }
}

#[test]
fn add_ssh_cleans_up_after_interruption_and_success() {
    use std::os::unix::fs::PermissionsExt;

    let f = empty_project();
    let head = f.head();
    let mut args = vec![
        "add",
        "alice",
        "login",
        "--type",
        "ssh_private_key",
        "--public",
        "login_pub",
    ];
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        f.run_env(&args, None, &[NO_NIX])
            .expect_refusal("no tmpfs")
            .says("--allow-disk-staging")
            .says("macs-without-nix.md");
        assert_eq!(f.head(), head);
        assert_eq!(f.status(), "");
        assert_eq!(f.staging_roots(), Vec::<std::path::PathBuf>::new());
        args.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    let tool = f.scratch("pause-keygen");
    std::fs::write(
        &tool,
        "#!/bin/sh\nssh-keygen \"$@\" || exit 1\nexec sleep 30\n",
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let interrupted = f.interrupt_when(
        &|_| f.holds_staged("OPENSSH PRIVATE KEY"),
        rustix::process::Signal::INT,
        harness::Addressee::Group,
        &args,
        "",
        &[NO_NIX, ("SAFIX_SSH_KEYGEN", tool.to_str().unwrap())],
    );
    assert_eq!(interrupted.code, Some(130), "{}", interrupted.stderr);
    assert_eq!(f.head(), head);
    assert_eq!(f.status(), "");
    assert_eq!(f.staging_roots(), Vec::<std::path::PathBuf>::new());
    f.run_env(&args, None, &[NO_NIX])
        .expect_success("create SSH key");
    assert_eq!(f.staging_roots(), Vec::<std::path::PathBuf>::new());
    assert_eq!(f.status(), "");
    let public = f.run_env(&["get", "alice", "login_pub"], None, &[NO_NIX]);
    assert!(public.succeeded() && public.stdout.starts_with(b"ssh-ed25519 "));
}

#[test]
fn add_rolls_back_when_the_terminal_closes_before_confirmation() {
    let f = empty_project();
    let head = f.head();
    f.set_on_a_terminal(&["add", "alice", "api_token"], "unconfirmed\n")
        .expect_refusal("confirmation missing")
        .says("no confirmation read")
        .silent_about("unconfirmed");
    assert_eq!(f.head(), head);
    assert_eq!(f.status(), "");
}

#[test]
fn add_rolls_back_a_hangup_while_reading() {
    let f = empty_project();
    let head = f.head();
    let run = f.interrupt_when(
        &|_| true,
        rustix::process::Signal::HUP,
        harness::Addressee::Group,
        &["add", "alice", "session"],
        "unfinished",
        &[NO_NIX],
    );
    assert_eq!(run.code, Some(129));
    assert_eq!(f.head(), head);
    assert_eq!(f.status(), "");
}

#[test]
fn add_restores_the_project_when_the_controlling_terminal_disappears() {
    let f = empty_project();
    let head = f.head();
    let index = f.git(&["write-tree"]);
    f.disconnect_at_value_prompt(&["add", "alice", "session"], &[NO_NIX]);
    assert_eq!(f.status(), "");
    assert_eq!(f.git(&["write-tree"]), index);
    assert_eq!(f.head(), head);
}

#[test]
fn add_guides_the_holder_and_requires_approval() {
    let f = empty_project();
    let head = f.head();
    let index = f.git(&["write-tree"]);
    for answer in ["no", "yes"] {
        let run = f.dialogue(
            &["add"],
            &[
                ("Type in a value", "2"),
                ("Which one", "5"),
                ("Who holds", ""),
                ("What is its name", "session"),
                ("What is it for", "test"),
                ("Name the public", ""),
                ("When does it expire", "9999-12-31"),
                ("Add this secret", answer),
            ],
            &[NO_NIX],
        );
        if answer == "no" {
            run.expect_refusal("declined")
                .says("Add session for alice")
                .says("9999-12-31")
                .says("session_public");
            assert_eq!(f.head(), head);
            assert_eq!(f.git(&["write-tree"]), index);
        } else {
            run.expect_success("approved")
                .says("Next: safix get alice session");
            let value = f.run_env(&["get", "alice", "session"], None, &[NO_NIX]);
            assert!(value.succeeded() && !value.stdout.is_empty());
            let public = f.run_env(&["get", "alice", "session_public"], None, &[NO_NIX]);
            assert!(public.succeeded() && public.stdout.starts_with(b"age1"));
        }
        assert_eq!(f.status(), "");
    }
}

#[test]
fn three_commands_from_a_dotenv_to_a_running_process() {
    let fixture = Fixture::new();
    fixture.git(&["rm", "-q", ".sops.yaml"]);
    fixture.git(&["commit", "-q", "-m", "nothing declared"]);
    std::fs::write(
        fixture.repo.join(".env"),
        "API_KEY=key-canary-1\nNodeEnv='node-canary-2'\n",
    )
    .unwrap();

    let custody = fixture.work.join("custody");
    std::fs::create_dir_all(&custody).unwrap();
    std::fs::set_permissions(
        &custody,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let identity = custody.join("keys.txt");
    let identity = identity.to_str().unwrap();
    let environment = [
        NO_NIX,
        ("SAFIX_AGE_KEY_FILE", identity),
        ("SOPS_AGE_KEY_FILE", identity),
    ];

    let mut output = fixture
        .run_env(&["init", "--from", ".env", "--yes"], None, &environment)
        .expect_success("init")
        .combined();
    // The identity minted is hybrid, so every step below runs over a hybrid
    // recipient: sops wrapping to it on import and unwrapping on run.
    assert!(
        std::fs::read_to_string(identity)
            .unwrap()
            .contains("AGE-SECRET-KEY-PQ-1"),
        "init did not mint a hybrid identity"
    );
    assert!(
        output.contains("hybrid post-quantum identity minted"),
        "init's plan did not name the hybrid kind:\n{output}"
    );

    // An entry named apart from the variable it delivers, as a person who
    // renamed it would leave it: the import finds it by the variable the
    // contract names, and a reading that guessed the entry from the key would
    // not.
    let declarations = fixture.repo.join("safix.toml");
    let scaffolded = std::fs::read_to_string(&declarations).unwrap();
    let renamed = scaffolded.replacen("API_KEY = {}", "api = { variable = \"API_KEY\" }", 1);
    assert_ne!(
        renamed, scaffolded,
        "init did not declare API_KEY:\n{scaffolded}"
    );
    std::fs::write(&declarations, renamed).unwrap();
    fixture.git(&["commit", "-q", "-am", "name the entry"]);

    output.push_str(
        &fixture
            .run_env(
                &["import", ".env", "--delete-source", "--yes"],
                None,
                &environment,
            )
            .expect_success("import")
            .combined(),
    );
    let mut run = vec!["run", "--all"];
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        run.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    run.extend_from_slice(&["--", "sh", "-c", "printf '%s|%s' \"$API_KEY\" \"$NodeEnv\""]);
    let ran = fixture
        .run_env(&run, None, &environment)
        .expect_success("run");

    assert_eq!(
        String::from_utf8(ran.stdout.clone()).unwrap(),
        "key-canary-1|node-canary-2"
    );
    assert!(!fixture.repo.join(".env").exists());
    output.push_str(&ran.stderr);
    output.push_str(&fixture.git(&["log", "--all", "-p", "--format=%B"]));
    assert!(!output.contains("canary"), "a value escaped:\n{output}");
}
