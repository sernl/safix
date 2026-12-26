//! `safix sync` and `safix audit` with AWS Secrets Manager and Parameter
//! Store, driven against a modelled AWS CLI and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; the CLI is
//! `tests/support/aws-stub.rs`, whose header says where its answers come from.
//! It fails any invocation whose argument vector or environment carries a value
//! it holds or a line of its spool's `forbidden` file, any value passed other
//! than as `file:///dev/stdin`, and any operation that could delete, so a run
//! that succeeds here sent no value on the command line and deleted nothing.
//! `aws_cli.rs` holds the same vectors to the real CLI against moto.
//!
//! Neither service offers check-and-set on a change, and these tests pin what
//! safix does instead: a create the service refuses when the name exists, and a
//! change preceded by a recheck of the version this run read.
//! `harness::refuse_a_real_secret_server` holds every run to the stub.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::json;

const NOTHING_TO_FEED: &str = "";

const SECRETS: &str = "aws-secrets-manager";
const PARAMETERS: &str = "aws-parameter-store";

/// alice's `db-password` mapped to `name` on `target` with `mode`, and her
/// safix value set to `value`.
fn declared(target: &str, mode: &str, name: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.store_settings_are(target, json!({ "region": "us-east-1" }));
    fixture.seed_store_mapping(
        target,
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "name": name }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.aws_env();
    environment.extend(
        switches
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(arguments, NOTHING_TO_FEED, &borrowed)
}

/// Every invocation the stub saw was one of the operations that cannot
/// delete, and none carried the value.
fn only_safe_operations(fixture: &Fixture, value: &str) {
    let vectors = fixture.aws_recorded("argv");
    assert!(
        !vectors.is_empty(),
        "the CLI was never run, so this asserts nothing"
    );
    for vector in vectors {
        assert!(
            [
                "sts get-caller-identity ",
                "secretsmanager get-secret-value ",
                "secretsmanager describe-secret ",
                "secretsmanager create-secret ",
                "secretsmanager put-secret-value ",
                "secretsmanager list-secrets ",
                "ssm get-parameter ",
                "ssm put-parameter ",
                "ssm describe-parameters ",
            ]
            .iter()
            .any(|operation| vector.starts_with(operation)),
            "safix ran {vector:?}"
        );
        assert!(!vector.contains(value), "{vector:?} carries the value");
    }
}

/// A push creates the secret with the value read from standard input.
#[test]
fn a_push_creates_the_secret_from_standard_input() {
    let fixture = declared(
        SECRETS,
        "safix-to-aws-secrets-manager",
        "app/db",
        "created-s3cret\n",
    );
    std::fs::create_dir_all(fixture.aws_spool()).unwrap();
    std::fs::write(fixture.aws_spool().join("forbidden"), "created-s3cret\n").unwrap();

    run(&fixture, &["sync", SECRETS], &[]).expect_success("a push into Secrets Manager");

    assert_eq!(fixture.aws_holds("sm", "app/db"), ["created-s3cret\n"]);
    assert!(
        fixture
            .aws_recorded("argv")
            .iter()
            .any(|vector| vector.starts_with(
                "secretsmanager create-secret --name app/db --secret-string file:///dev/stdin"
            )),
        "the value was not passed as file:///dev/stdin"
    );
    only_safe_operations(&fixture, "created-s3cret");
}

/// A change rechecks the version it read, then adds a version and keeps the
/// old one.
#[test]
fn a_change_rechecks_the_version_and_keeps_the_old_one() {
    let fixture = declared(SECRETS, "safix-to-aws-secrets-manager", "app/db", "second");
    fixture.aws_seed_secret("app/db", &["first"]);

    run(&fixture, &["sync", SECRETS], &[]).expect_success("a change in Secrets Manager");

    assert_eq!(fixture.aws_holds("sm", "app/db"), ["first", "second"]);
    let vectors = fixture.aws_recorded("argv");
    let recheck = vectors
        .iter()
        .position(|vector| vector.starts_with("secretsmanager describe-secret "))
        .expect("no recheck of the version");
    let write = vectors
        .iter()
        .position(|vector| vector.starts_with("secretsmanager put-secret-value "))
        .expect("no write");
    assert!(recheck < write, "the recheck did not precede the write");
    only_safe_operations(&fixture, "second");
}

/// A secret that gained a version after this run read it is refused at the
/// recheck, and nothing is written.
#[test]
fn a_secret_changed_after_the_read_is_refused_at_the_recheck() {
    let fixture = declared(SECRETS, "safix-to-aws-secrets-manager", "app/db", "ours");
    fixture.aws_seed_secret("app/db", &["theirs"]);

    run(
        &fixture,
        &["sync", SECRETS],
        &[("SAFIX_AWS_STUB_MOVES", "app/db")],
    )
    .expect_refusal("a write onto a secret that moved")
    .says("changed after this run read it");

    assert_eq!(fixture.aws_holds("sm", "app/db"), ["theirs", "theirs"]);
    assert_eq!(
        fixture.aws_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A name another writer creates between this run's read and its create is
/// refused by the service, and the other writer's value is kept.
#[test]
fn a_secret_created_after_the_read_is_refused_by_the_create() {
    let fixture = declared(SECRETS, "safix-to-aws-secrets-manager", "app/db", "ours");

    run(
        &fixture,
        &["sync", SECRETS],
        &[("SAFIX_AWS_STUB_APPEARS", "app/db=theirs")],
    )
    .expect_refusal("a create onto a name another writer took")
    .says("changed after this run read it");

    assert_eq!(fixture.aws_holds("sm", "app/db"), ["theirs"]);
    assert_eq!(
        fixture.aws_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A parameter another writer creates between the read and the create is
/// refused by `put-parameter` without `--overwrite`.
#[test]
fn a_parameter_created_after_the_read_is_refused_by_the_create() {
    let fixture = declared(
        PARAMETERS,
        "safix-to-aws-parameter-store",
        "/app/db",
        "ours",
    );

    run(
        &fixture,
        &["sync", PARAMETERS],
        &[("SAFIX_AWS_STUB_APPEARS", "/app/db=theirs")],
    )
    .expect_refusal("a create onto a parameter another writer took")
    .says("changed after this run read it");

    assert_eq!(fixture.aws_holds("ssm", "/app/db"), ["theirs"]);
    assert_eq!(
        fixture.aws_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A service that keeps something other than the value sent fails the run on
/// both targets, saying so, and the version the write superseded is kept.
#[test]
fn a_write_that_reads_back_differently_is_reported() {
    for (target, mode, kind, name, read_back) in [
        (
            SECRETS,
            "safix-to-aws-secrets-manager",
            "sm",
            "app/db",
            "--version-id 00000000-0000-4000-8000-000000000001",
        ),
        (
            PARAMETERS,
            "safix-to-aws-parameter-store",
            "ssm",
            "/app/db",
            "get-parameter --name /app/db:2 --with-decryption",
        ),
    ] {
        let fixture = declared(target, mode, name, "sent-value");
        if target == SECRETS {
            fixture.aws_seed_secret(name, &["first-value"]);
        } else {
            fixture.aws_seed_parameter(name, "SecureString", &["first-value"]);
        }

        run(
            &fixture,
            &["sync", target],
            &[("SAFIX_AWS_STUB_GARBLES", "1")],
        )
        .expect_refusal("a write the service changed")
        .says("did not return the value that was sent")
        .silent_about("sent-value");

        assert_eq!(
            fixture.aws_holds(kind, name),
            ["first-value", "sent-value!"]
        );
        assert!(
            fixture
                .aws_recorded("argv")
                .iter()
                .any(|vector| vector.contains(read_back)),
            "the write was not read back by its version"
        );
    }
}

/// A parameter is created as a `SecureString`, and a change keeps its history.
#[test]
fn a_parameter_is_created_secure_and_a_change_keeps_its_history() {
    let fixture = declared(
        PARAMETERS,
        "safix-to-aws-parameter-store",
        "/app/db",
        "first",
    );
    run(&fixture, &["sync", PARAMETERS], &[]).expect_success("a create in Parameter Store");
    assert!(
        fixture
            .aws_recorded("argv")
            .iter()
            .any(|vector| vector.contains("--type SecureString --value file:///dev/stdin"))
    );

    fixture
        .run_with(&["set", "alice", "db-password"], "second")
        .expect_success("a new value in safix");
    run(&fixture, &["sync", PARAMETERS], &[]).expect_success("a change in Parameter Store");

    assert_eq!(fixture.aws_holds("ssm", "/app/db"), ["first", "second"]);
    only_safe_operations(&fixture, "second");
}

/// A pull copies the parameter's value into safix and writes nothing to AWS.
#[test]
fn a_pull_writes_the_parameters_value_into_safix() {
    let fixture = declared(
        PARAMETERS,
        "aws-parameter-store-to-safix",
        "/app/db",
        "before",
    );
    fixture.aws_seed_parameter("/app/db", "SecureString", &["from-aws"]);

    run(&fixture, &["sync", PARAMETERS], &[]).expect_success("a pull from Parameter Store");

    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "from-aws");
    assert_eq!(
        fixture.aws_recorded("writes"),
        [] as [std::string::String; 0]
    );
}

/// A CLI with no credentials is refused before any mapping is read, naming
/// the login.
#[test]
fn a_cli_without_credentials_is_refused_naming_the_login() {
    let fixture = declared(SECRETS, "safix-to-aws-secrets-manager", "app/db", "unsent");

    run(
        &fixture,
        &["sync", SECRETS],
        &[("SAFIX_AWS_STUB_SIGNED_OUT", "1")],
    )
    .expect_refusal("a run without credentials")
    .says("aws login");

    let vectors = fixture.aws_recorded("argv");
    assert_eq!(
        vectors.len(),
        1,
        "a mapping was read after the preflight: {vectors:?}"
    );
    assert!(vectors[0].starts_with("sts get-caller-identity "));
}

/// A value holding a carriage return is refused before anything is sent,
/// because the CLI's `file://` reader would turn it into a newline.
#[test]
fn a_carriage_return_is_refused_before_anything_is_sent() {
    let fixture = declared(
        SECRETS,
        "safix-to-aws-secrets-manager",
        "app/db",
        "line\r\nnext",
    );

    run(&fixture, &["sync", SECRETS], &[])
        .expect_refusal("a value the CLI would change")
        .says("carriage return");

    assert_eq!(
        fixture.aws_holds("sm", "app/db"),
        [] as [std::string::String; 0]
    );
    assert!(
        fixture
            .aws_recorded("argv")
            .iter()
            .all(|vector| !vector.contains("create-secret") && !vector.contains("put-secret-value"))
    );
}

/// A name that resolves to another secret, the way a partial ARN does, is
/// refused rather than read or written.
#[test]
fn a_name_answered_by_another_secret_is_refused() {
    let fixture = declared(SECRETS, "safix-to-aws-secrets-manager", "app/db", "unsent");
    fixture.aws_seed_secret("app/db-AbCdEf", &["someone-elses"]);

    run(
        &fixture,
        &["sync", SECRETS],
        &[("SAFIX_AWS_STUB_ANSWERS_AS", "app/db=app/db-AbCdEf")],
    )
    .expect_refusal("a name another secret answers to")
    .says("names 2 secrets")
    .silent_about("someone-elses");

    assert_eq!(fixture.aws_holds("sm", "app/db-AbCdEf"), ["someone-elses"]);
    assert_eq!(
        fixture.aws_recorded("writes"),
        [] as [std::string::String; 0]
    );
}
