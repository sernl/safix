//! Reader loss is independent of deadlines and of a successful rewrap.

mod harness;

use harness::Fixture;

fn declare(f: &Fixture, body: &str) -> std::io::Result<()> {
    std::fs::write(
        f.repo.join("safix.toml"),
        format!(
            "[project]\nname='example'\nrevision='1.0'\n[users.alice]\nrecipient='{}'\n[users.bob]\nrecipient='{}'\n{body}",
            f.alice, f.bob
        ),
    )?;
    commit(f);
    f.run(&["fix", "--yes"]).expect_success("generate policy");
    commit(f);
    Ok(())
}

fn commit(f: &Fixture) {
    f.git(&["add", "-A"]);
    f.git(&["commit", "-q", "--allow-empty", "-m", "declare"]);
}

#[test]
fn membership_and_repair_leave_each_exposure_open_until_replaced_or_accepted() -> std::io::Result<()>
{
    let f = Fixture::new();
    declare(
        &f,
        &format!(
            "[users.carol]\nrecipient='{}'\n[groups.ops]\nmembers=['bob','carol']\n[profiles.default]\n\
         FIRST={{held_by='alice', shared_with=['ops']}}\n\
         SECOND={{held_by='alice', shared_with=['ops']}}\n",
            harness::recipient_of(&{
                let key = f.work.join("carol.age");
                harness::mint_identity(&key);
                key
            })
        ),
    )?;
    for name in ["first", "second"] {
        f.run_with(&["set", "alice", name], "before")
            .expect_success("write");
    }
    f.run(&["group", "remove", "ops", "bob"])
        .expect_success("remove");
    f.run(&["list", "alice"]).says("exposed");
    f.run(&["fix", "--yes"]).expect_success("rewrap");
    commit(&f);
    f.run(&["check"])
        .expect_refusal("still exposed")
        .says("exposed");
    f.run(&["rotate", "--exposed", "--yes"])
        .expect_success("report hand replacements")
        .says("safix set alice first")
        .says("safix set alice second");
    f.run_with(&["set", "alice", "first"], "after")
        .expect_success("replace");
    f.run(&["rotate", "--exposed"])
        .silent_about("set alice first")
        .says("set alice second");
    f.run(&[
        "rotate",
        "--accept-exposure",
        "alice",
        "second",
        "--reason",
        "retired upstream",
    ])
    .expect_success("accept");
    assert!(
        f.git(&["log", "-1", "--format=%B"])
            .contains("retired upstream")
    );
    f.run(&["check"]).expect_success("settled");
    Ok(())
}

#[test]
fn removal_transfers_and_reencrypts_under_the_remaining_key() -> std::io::Result<()> {
    let f = Fixture::new();
    let key = f.work.join("departing.age");
    harness::mint_identity(&key);
    let recipient = harness::recipient_of(&key);
    declare(
        &f,
        &format!(
            "[users.carol]\nrecipient='{recipient}'\n[groups.ops]\nmembers=['bob','carol']\n\
             [profiles.default]\nTOKEN={{held_by='carol', shared_with=['alice']}}\n\
             EXTRA={{held_by='alice', shared_with=['carol']}}\n\
             RAW={{held_by='alice', shared_with=['ops'], format='age'}}\n",
        ),
    )?;
    for name in ["token", "extra", "raw"] {
        f.run_with(&["set", "alice", name], "before")
            .expect_success("write");
    }
    let key_path = key.to_string_lossy();
    let as_carol = |name: &str| {
        f.run_env(
            &["get", "alice", name],
            None,
            &[("SOPS_AGE_KEY_FILE", &key_path)],
        )
    };
    for name in ["token", "extra", "raw"] {
        assert!(as_carol(name).succeeded());
    }
    let head = f.head();
    f.run(&["removeuser", "carol", "--successor", "alice", "--dry-run"])
        .expect_success("preview")
        .says("token")
        .says("extra")
        .says("raw");
    assert_eq!(f.head(), head);
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    f.run(&["removeuser", "carol", "--successor", "alice", "--yes"])
        .expect_success("remove");
    assert_eq!(f.git(&["rev-parse", "HEAD^"]).trim(), head);
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    for name in ["token", "extra", "raw"] {
        assert_eq!(f.run(&["get", "alice", name]).output().trim(), "before");
        f.run_with(&["set", "alice", name], "after")
            .expect_success("replace");
        assert_eq!(f.run(&["get", "alice", name]).output().trim(), "after");
        assert!(!as_carol(name).succeeded());
    }
    f.run(&["check"])
        .expect_refusal("uninspectable raw age roster")
        .says("Recipient roster cannot be audited")
        .says("1 finding(s)")
        .silent_about("is exposed");
    Ok(())
}

struct People {
    carol: String,
    recovery: String,
    host: String,
    alice_signs: String,
    carol_signs: String,
}

impl People {
    fn toml(&self, f: &Fixture) -> String {
        format!(
            r#"[project]
name='example'
revision='1.0'
[signing]
required=true
[users.alice]
recipient='{}'
signing_key='{}'
[users.bob]
recipient='{}'
managed_by='office'
[users.carol]
recipient='{}'
signing_key='{}'
recovery_recipients.paper.key='{}'
[organizations.office]
managers=['carol']
[groups.ops]
members=['bob','carol']
[machines.web]
recipient='{}'
owner='carol'
[services.api]
machines=['web']
owner='carol'
[profiles.default]
TOKEN={{held_by='carol', shared_with=['alice']}}
OTHER={{held_by='alice', shared_with=['carol']}}
BOTH={{carried_by=['alice','carol'], shared=true}}
"#,
            f.alice,
            self.alice_signs.trim(),
            f.bob,
            self.carol,
            self.carol_signs.trim(),
            self.recovery,
            self.host
        )
    }

    fn nix(&self, f: &Fixture, source: &str) -> String {
        format!(
            r#"{{
  inputs.safix.url = "path:{source}";
  outputs = {{ self, safix }}: {{
    safix.lib = safix.lib.mkVault {{
      root = self;
      modules = [ {{ flake.safix = {{
        signing.required = true;
        catalogue.both.shared = true;
        users.alice = {{
          recipient = "{}";
          signingKey = "{}";
          carries.both = {{ }};
          private.other = {{ }};
          sharedWith.carol.other = {{ }};
        }};
        users.bob = {{ recipient = "{}"; managedBy = "office"; }};
        users.carol = {{
          recipient = "{}";
          signingKey = "{}";
          recoveryRecipients.paper.key = "{}";
          private.token = {{ }};
          sharedWith.alice.token = {{ }};
          carries.both = {{ }};
        }};
        organizations.office.managers = [ "carol" ];
        groups.ops.members = [ "bob" "carol" ];
        machines.web = {{ recipient = "{}"; owner = "carol"; }};
        services.api = {{ machines = [ "web" ]; owner = "carol"; }};
      }}; }} ];
    }};
  }};
}}"#,
            f.alice,
            self.alice_signs.trim(),
            f.bob,
            self.carol,
            self.carol_signs.trim(),
            self.recovery,
            self.host
        )
    }
}

fn signed_project(source: Option<&str>) -> std::io::Result<()> {
    let f = Fixture::new();
    let recipient = |name: &str| {
        let key = f.work.join(name);
        harness::mint_identity(&key);
        harness::recipient_of(&key)
    };
    let (key, alice_signs) = f.signing_key("signer");
    let people = People {
        carol: recipient("departing.age"),
        recovery: recipient("paper.age"),
        host: recipient("machine.age"),
        alice_signs,
        carol_signs: f.signing_key("other").1,
    };
    let file = if let Some(source) = source {
        std::fs::write(f.repo.join("flake.nix"), people.nix(&f, source))?;
        commit(&f);
        assert!(
            harness::confined("nix")
                .current_dir(&f.repo)
                .args(["flake", "lock"])
                .status()?
                .success()
        );
        "flake.nix"
    } else {
        std::fs::write(f.repo.join("safix.toml"), people.toml(&f))?;
        "safix.toml"
    };
    commit(&f);
    let signing = key.to_string_lossy();
    let env = [
        ("SAFIX_NIX", "nix"),
        ("SAFIX_SIGNING_KEY", signing.as_ref()),
    ];
    let run = |args: &[&str], input: Option<&str>| f.run_env(args, input, &env);
    run(&["sign", "--adopt"], Some("yes\n")).expect_success("adopt");
    run(&["fix", "--yes"], None).expect_success("policy");
    let names = ["token", "other", "both"];
    for name in names {
        run(&["set", "alice", name], Some("before")).expect_success("write");
    }
    let removed = |identity: &str, name: &str| {
        let path = f.work.join(identity);
        f.run_env(
            &["get", "alice", name],
            None,
            &[
                ("SAFIX_NIX", "nix"),
                ("SOPS_AGE_KEY_FILE", &path.to_string_lossy()),
            ],
        )
    };
    for identity in ["departing.age", "paper.age"] {
        removed(identity, "other").expect_success("former identity can read");
    }
    let args = ["removeuser", "carol", "--successor", "alice", "--yes"];
    let head = f.head();
    run(&args, None).expect_refusal("a signed change needs review");
    assert_eq!(f.head(), head);
    f.approve_once(&args, &env)
        .expect_success("approve removal")
        .says("machines.web.owner")
        .says("services.api.owner")
        .says("organizations.office.managers")
        .says("groups.ops.members");
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), head);
    let next = std::fs::read_to_string(f.repo.join(file))?;
    assert!(!next.contains("carol"));
    assert!(!next.contains(&people.recovery));
    run(&["check"], None)
        .expect_refusal("copied values")
        .says("exposed");
    for name in names {
        assert_eq!(run(&["get", "alice", name], None).output().trim(), "before");
        run(&["set", "alice", name], Some("after")).expect_success("replace");
        for identity in ["departing.age", "paper.age"] {
            removed(identity, name).expect_refusal("retired identity");
        }
    }
    run(&["check"], None).expect_success("signed replacement");
    Ok(())
}

#[test]
fn signed_removal_in_toml() -> std::io::Result<()> {
    signed_project(None)
}

#[test]
fn signed_removal_in_nix() -> std::io::Result<()> {
    let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") else {
        return Ok(());
    };
    signed_project(Some(&source))
}

#[test]
fn only_reader_requires_a_deliberate_decision() -> std::io::Result<()> {
    let f = Fixture::new();
    declare(&f, "[profiles.default]\nPRIVATE={held_by='bob'}\n")?;
    let head = f.head();
    f.run(&["removeuser", "alice", "--yes"])
        .expect_refusal("remove yourself");
    f.run(&["removeuser", "bob", "--yes"])
        .expect_refusal("drop only holder")
        .says("--successor");
    assert_eq!(f.head(), head);
    f.run(&["removeuser", "bob", "--discard-entries", "--yes"])
        .expect_success("discard");
    assert!(!f.git(&["show", "HEAD:safix.toml"]).contains("PRIVATE"));
    Ok(())
}
