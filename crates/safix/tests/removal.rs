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
fn self_removal_checks_the_key_even_under_another_name() -> std::io::Result<()> {
    let f = Fixture::new();
    let key = f.work.join("departing.age");
    harness::mint_identity(&key);
    declare(
        &f,
        &format!("[users.carol]\nrecipient='{}'\n", harness::recipient_of(&key)),
    )?;
    let head = f.head();
    let key = key.to_string_lossy();
    let env = [("SOPS_AGE_KEY_FILE", key.as_ref())];
    let args = ["removeuser", "carol", "--yes"];
    f.run_env(&args, None, &env)
        .expect_refusal("a different login with the same key")
        .says("identity");
    assert_eq!(f.head(), head);
    f.run_env(&args, Some("yes\n"), &env)
        .expect_success("explicit lockout confirmation");
    Ok(())
}

#[test]
fn key_changes_in_toml() -> std::io::Result<()> {
    key_changes(None)
}

#[test]
fn key_changes_in_nix() -> std::io::Result<()> {
    if let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") {
        key_changes(Some(&source))?;
    }
    Ok(())
}

fn key_changes(source: Option<&str>) -> std::io::Result<()> {
    let f = Fixture::new();
    let path = f.repo.join(if source.is_some() { "flake.nix" } else { "safix.toml" });
    let configure = |bob: &str, paper: &str, web: &str| -> std::io::Result<()> {
        let alice = &f.alice;
        let declaration = if let Some(source) = source {
            format!(r#"{{
  inputs.safix.url = "path:{source}";
  outputs = {{ self, safix }}: {{
    safix.lib = safix.lib.mkVault {{
      root = self;
      modules = [ {{ flake.safix = {{
        users.alice = {{
          recipient = "{alice}";
          recoveryRecipients.paper.key = "{paper}";
          private.token = {{ }};
          sharedWith.bob.token = {{ }};
          private.raw.format = "age";
          sharedWith.web.raw = {{ }};
        }};
        users.bob.recipient = "{bob}";
        machines.web = {{ recipient = "{web}"; owner = "alice"; }};
      }}; }} ];
    }};
  }};
}}"#)
        } else {
            format!(r"[project]
name='example'
revision='1.0'
[users.alice]
recipient='{alice}'
recovery_recipients.paper.key='{paper}'
[users.bob]
recipient='{bob}'
[machines.web]
recipient='{web}'
owner='alice'
[profiles.default]
TOKEN={{held_by='alice',shared_with=['bob']}}
RAW={{held_by='alice',shared_with=['web'],format='age'}}
")
        };
        std::fs::write(&path, declaration)?;
        if source.is_some() {
            f.git(&["add", "--force", "flake.nix"]);
        }
        commit(&f);
        Ok(())
    };
    let mint = |name: &str| {
        let key = f.work.join(name);
        harness::mint_identity(&key);
        harness::recipient_of(&key)
    };
    let paper = mint("paper.age");
    let other = mint("other.age");
    let web = mint("web.age");
    configure(&f.bob, &paper, &web)?;
    if source.is_some() {
        assert!(harness::confined("nix").current_dir(&f.repo).args(["flake", "lock"]).status()?.success());
        commit(&f);
    }
    let run = |args: &[&str], value| f.run_env(args, value, &[("SAFIX_NIX", "nix")]);
    run(&["fix", "--yes"], None).expect_success("policy");
    commit(&f);
    run(&["set", "alice", "token"], Some("before")).expect_success("write");
    run(&["set", "alice", "raw"], Some("before")).expect_success("write raw");
    configure(&other, &mint("backup.age"), &mint("new-web.age"))?;
    run(&["fix", "--yes"], None).expect_success("ordinary key replacement").says("--record-key-loss");
    commit(&f);
    run(&["check"], None)
        .expect_refusal("uninspectable raw audience only")
        .says("Recipient roster cannot be audited")
        .says("1 finding(s)")
        .silent_about("is exposed");
    configure(&f.bob, &paper, &web)?;
    run(&["fix", "--yes", "--record-key-loss"], None).expect_success("key lost");
    commit(&f);
    run(&["check"], None)
        .expect_refusal("replace both values")
        .says("exposed")
        .says("3 finding(s)");
    std::fs::remove_file(f.repo.join(".safix/exposures.json"))?;
    commit(&f);
    run(&["check"], None).expect_refusal("deleted record").says("Restore the missing");
    std::fs::write(f.repo.join(".git/shallow"), format!("{}\n", f.head().trim()))?;
    run(&["check"], None).expect_refusal("incomplete history").says("shallow");
    Ok(())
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
fn unchanged_values_do_not_close_exposure() -> std::io::Result<()> {
    let f = Fixture::new();
    declare(
        &f,
        "[profiles.default]\nRAW={held_by='alice',shared_with=['bob'],format='age'}\n",
    )?;
    f.run_with(&["set", "alice", "raw"], "before")
        .expect_success("original");
    f.run(&["removeuser", "bob", "--yes"])
        .expect_success("remove");
    f.run_with(&["set", "alice", "raw"], "before")
        .expect_success("unchanged")
        .says("exposure remains open");
    f.run(&["rotate", "--exposed"]).says("set alice raw");
    f.run_with(&["set", "alice", "raw"], "after")
        .expect_success("replace");
    f.run(&["rotate", "--exposed"])
        .silent_about("set alice raw");
    Ok(())
}

fn conflict(f: &Fixture, branch: &str) -> std::io::Result<()> {
    let output = harness::confined("git")
        .current_dir(&f.repo)
        .args(["merge", "--no-edit", branch])
        .output()?;
    assert!(!output.status.success());
    let path = ".safix/exposures.json";
    assert!(f.git(&["ls-files", "-u", "--", path]).contains(path));
    // Resolve the other paths so a ciphertext conflict cannot mask this one.
    for file in f
        .git(&["diff", "--cached", "--name-only", "HEAD"])
        .lines()
        .filter(|file| *file != path)
    {
        if !f.git(&["ls-files", "-u", "--", file]).is_empty() {
            f.git(&["add", "-A", "--", file]);
        }
        f.git(&[
            "restore",
            "--source=HEAD",
            "--staged",
            "--worktree",
            "--",
            file,
        ]);
    }
    assert!(f.git(&["ls-files", "-u", "--", path]).contains(path));
    f.run(&["check"])
        .expect_refusal("unresolved exposures")
        .says("exposure");
    std::fs::remove_file(f.repo.join(path))?;
    f.run(&["check"])
        .expect_refusal("deleting the conflicted file does not resolve it")
        .says("exposure");
    Ok(())
}

#[test]
fn concurrent_losses_and_acceptance_cannot_silently_erase_an_exposure() -> std::io::Result<()> {
    for accept in [false, true] {
        let f = Fixture::new();
        let key = f.work.join("carol.age");
        harness::mint_identity(&key);
        declare(
            &f,
            &format!(
                "[users.carol]\nrecipient='{}'\n[profiles.default]\nFIRST={{held_by='alice',shared_with=['bob','carol']}}\nSECOND={{held_by='alice',shared_with=['carol']}}\n",
                harness::recipient_of(&key)
            ),
        )?;
        for name in ["first", "second"] {
            f.run_with(&["set", "alice", name], "before")
                .expect_success("write");
        }
        let remove = |who: &str| {
            f.run(&["removeuser", who, "--yes"])
                .expect_success("remove");
        };
        if accept {
            remove("bob");
        }
        f.git(&["branch", "other"]);
        f.git(&["switch", "-c", "local"]);
        if accept {
            f.run(&[
                "rotate",
                "--accept-exposure",
                "alice",
                "first",
                "--reason",
                "retired upstream",
            ])
            .expect_success("accept");
        } else {
            remove("bob");
        }
        f.git(&["switch", "other"]);
        remove("carol");
        conflict(&f, "local")?;
    }
    Ok(())
}

#[test]
fn merging_an_older_replacement_cannot_settle_a_later_removal() -> std::io::Result<()> {
    let f = Fixture::new();
    let key = f.work.join("carol.age");
    harness::mint_identity(&key);
    declare(
        &f,
        &format!(
            "[users.carol]\nrecipient='{}'\n[profiles.default]\nTOKEN={{held_by='alice',shared_with=['bob','carol']}}\n",
            harness::recipient_of(&key)
        ),
    )?;
    f.run_with(&["set", "alice", "token"], "before")
        .expect_success("write");
    f.run(&["removeuser", "bob", "--yes"])
        .expect_success("first loss");
    f.git(&["branch", "other"]);
    f.git(&["switch", "-c", "local"]);
    f.run_with(&["set", "alice", "token"], "after")
        .expect_success("replace for the first removal");
    f.run(&["check"]).expect_success("first loss settled");
    let changes = f.git(&["diff", "--name-only", "other", "local"]);
    let stamp = changes
        .lines()
        .find(|path| path.ends_with(".stamps"))
        .ok_or_else(|| std::io::Error::other("missing replacement record"))?;
    f.git(&["switch", "other"]);
    f.run(&["removeuser", "carol", "--yes"])
        .expect_success("second loss");
    // Git can take the changed stamp cleanly, even if the ciphertext conflicts.
    f.git(&["checkout", "local", "--", stamp]);
    commit(&f);
    f.run(&["check"])
        .expect_refusal("later loss")
        .says("exposed");
    f.run(&["rotate", "--exposed"]).says("set alice token");
    Ok(())
}

#[test]
fn a_transfer_does_not_lose_an_earlier_exposure() -> std::io::Result<()> {
    let f = Fixture::new();
    let key = f.work.join("carol.age");
    harness::mint_identity(&key);
    declare(
        &f,
        &format!(
            "[users.carol]\nrecipient='{}'\n[profiles.default]\nTOKEN={{held_by='bob',shared_with=['alice','carol']}}\n",
            harness::recipient_of(&key)
        ),
    )?;
    f.run_with(&["set", "alice", "token"], "before")
        .expect_success("write");
    f.run(&["removeuser", "carol", "--yes"])
        .expect_success("first loss");
    f.run(&["rotate", "--exposed"]).says("set bob token");
    f.run(&["removeuser", "bob", "--successor", "alice", "--yes"])
        .expect_success("transfer");
    f.run(&["rotate", "--exposed"]).says("set alice token");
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
            r"[project]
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
",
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

fn verify_keys(f: &Fixture, before: bool) -> std::io::Result<()> {
    use std::process::Stdio;

    let files = f.git(&["ls-files", "--", "secrets/safix/*.yaml"]);
    assert_ne!(files, "");
    for file in files.lines() {
        for identity in ["age-key.txt", "departing.age", "paper.age"] {
            let opened = harness::confined(harness::real_sops())
                .arg("--decrypt")
                .arg(f.repo.join(file))
                .env("SOPS_AGE_KEY_FILE", f.work.join(identity))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?
                .success();
            assert_eq!(
                opened,
                before || identity == "age-key.txt",
                "{file}: {identity}"
            );
        }
    }
    Ok(())
}

fn exposure_history(f: &Fixture, env: &[(&str, &str)]) -> std::io::Result<()> {
    let run = |args: &[&str]| f.run_env(args, None, env);
    run(&[
        "rotate",
        "--accept-exposure",
        "alice",
        "other",
        "--reason",
        "retired upstream",
    ])
    .expect_success("accept one exposure");
    let accepted = f.head();
    let author = f.git(&["log", "-1", "--format=%an"]);
    let path = f.repo.join(".safix/exposures.json");
    let record = std::fs::read(&path)?;
    let mut changed: serde_json::Value = serde_json::from_slice(&record)?;
    let entries = changed
        .get_mut("entries")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| std::io::Error::other("missing exposure entries"))?;
    let key = entries
        .iter()
        .find_map(|(name, entry)| {
            entry
                .get("accepted")
                .is_none_or(serde_json::Value::is_null)
                .then(|| name.clone())
        })
        .ok_or_else(|| std::io::Error::other("expected an open exposure"))?;
    entries.remove(&key);
    std::fs::write(&path, serde_json::to_vec(&changed)?)?;
    commit(f);
    run(&["check"])
        .expect_refusal("one open exposure remains")
        .says(&format!("Last change: {}", f.head()))
        .says(&format!("Last acceptance: {accepted} by {author}"))
        .says("Git authors are claims, not proof")
        .says("1 open, 1 accepted")
        .says("disappeared without acceptance or replacement")
        .silent_about("retired upstream");
    std::fs::write(path, record)?;
    commit(f);
    Ok(())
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
        f.git(&["add", "--force", "flake.nix"]);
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
        run(
            &["--accept-recipients", "set", "alice", name],
            Some("before"),
        )
        .expect_success("write");
    }
    verify_keys(&f, true)?;
    let args = ["removeuser", "carol", "--successor", "alice", "--yes"];
    let head = f.head();
    run(&args, None).expect_refusal("a signed change needs review");
    assert_eq!(f.head(), head);
    f.approve_once(&args, &env)
        .expect_success("approve removal")
        .says("machines.web.owner")
        .says("services.api.owner")
        .says("organizations.office.managers")
        .says("groups.ops.members")
        .says("Review access to web");
    let exposures = f.repo.join(".safix/exposures.json");
    let record = std::fs::read(&exposures)?;
    std::fs::remove_file(&exposures)?;
    run(&["check"], None)
        .expect_refusal("removed record")
        .says("exposure")
        .says(&f.head());
    std::fs::write(&exposures, record)?;
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), head);
    let next = std::fs::read_to_string(f.repo.join(file))?;
    assert!(!next.contains("carol"));
    assert!(!next.contains(&people.recovery));
    run(&["check"], None)
        .expect_refusal("copied values")
        .says("exposed")
        .says("3 open, 0 accepted");
    exposure_history(&f, &env)?;
    for name in names {
        assert_eq!(run(&["get", "alice", name], None).output().trim(), "before");
        run(&["set", "alice", name], Some("after")).expect_success("replace");
    }
    verify_keys(&f, false)?;
    run(&["check"], None)
        .expect_success("signed replacement")
        .says("0 open, 1 accepted");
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

#[test]
fn a_repair_without_a_group_edit_schedules_generated_replacement() -> std::io::Result<()> {
    if !harness::envelope_or_skip() {
        return Ok(());
    }
    let f = Fixture::new();
    let body = format!(
        "[users.alice.recovery_recipients.paper]\nkey='{}'\n[profiles.default]\nTOKEN={{held_by='alice', type='hex', generate={{bytes=32}}}}\n",
        harness::recipient_of(&{
            let key = f.work.join("paper.age");
            harness::mint_identity(&key);
            key
        })
    );
    declare(&f, &body)?;
    f.run(&["generate", "alice", "token"])
        .expect_success("generate");
    let before = f
        .run(&["get", "alice", "token"])
        .expect_success("generated")
        .output();
    let path = f.repo.join("safix.toml");
    let text = std::fs::read_to_string(&path)?;
    let (users, _) = text
        .split_once("[users.alice.recovery_recipients.paper]")
        .ok_or_else(|| std::io::Error::other("missing test declaration"))?;
    let (_, profile) = text
        .split_once("[profiles.default]")
        .ok_or_else(|| std::io::Error::other("missing test declaration"))?;
    std::fs::write(path, format!("{users}[profiles.default]{profile}"))?;
    commit(&f);
    f.run(&["fix", "--yes"]).expect_success("narrow access");
    commit(&f);
    f.run(&["check", "--json"])
        .expect_refusal("no group edit")
        .says("safix::check::exposed");
    f.run(&["list", "--json", "alice"])
        .expect_success("list exposure")
        .says("\"exposed\"");
    f.run(&["rotate", "--exposed", "--yes"])
        .expect_success("generated replacement");
    let after = f
        .run(&["get", "alice", "token"])
        .expect_success("replaced")
        .output();
    if before == after {
        return Err(std::io::Error::other(
            "the generated value was not replaced",
        ));
    }
    f.run(&["check"]).expect_success("resolved");
    Ok(())
}

fn interrupt(f: &Fixture, checkpoint: usize) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::time::{Duration, Instant};
    let server = std::net::TcpListener::bind("127.0.0.1:0")?;
    server.set_nonblocking(true)?;
    let mut child = f
        .command(&["removeuser", "bob", "--yes"])
        .env("SAFIX_GIT", harness::git_shim())
        .env("SAFIX_SHIM_GIT", harness::real_git())
        .env("SAFIX_GIT_SHIM_BARRIER", server.local_addr()?.to_string())
        .spawn()?;
    let start = Instant::now();
    let mut count = 0usize;
    loop {
        match server.accept() {
            Ok((mut stream, _)) => {
                use std::io::Read as _;
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                let mut request = [0; 128];
                assert!(stream.read(&mut request)? > 0);
                count = count.saturating_add(1);
                if count == checkpoint {
                    child.kill()?;
                    child.wait()?;
                    return Ok(());
                }
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    child.try_wait()?.is_none(),
                    "publication ended before checkpoint"
                );
                assert!(start.elapsed() < Duration::from_secs(30));
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn interruption_at_each_install_and_commit_leaves_one_complete_tree() -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let f = Fixture::new();
    declare(
        &f,
        "[profiles.default]\nTOKEN={held_by='alice', shared_with=['bob']}\n",
    )?;
    f.run_with(&["set", "alice", "token"], "before")
        .expect_success("write");
    let head = f.head();
    let preview = ["removeuser", "bob", "--dry-run"];
    let marker = f.repo.join(".git/safix-rotation.json");
    interrupt(&f, 1)?;
    let journal = std::fs::read(&marker)?;
    let parsed: serde_json::Value = serde_json::from_slice(&journal)?;
    let changes = parsed
        .get("changes")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| std::io::Error::other("missing changes"))?;
    assert!(changes.contains_key("safix.toml") && changes.contains_key(".safix/exposures.json"));
    let mut writes = Vec::new();
    for path in changes.keys() {
        let target = f.repo.join(path);
        let bytes = match std::fs::read(&target) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        writes.push((target, bytes));
    }
    writes.sort_by(|a, b| a.0.cmp(&b.0));
    // Replay each durable prefix of the actual ordered writes, without a production fail point.
    for cut in 0..=writes.len() {
        f.run(&preview).expect_success("undo interrupted writes");
        assert_eq!(f.head(), head);
        assert_eq!(f.git(&["status", "--porcelain"]), "");
        assert!(!marker.exists());
        std::io::Write::write_all(
            &mut std::fs::File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&marker)?,
            &journal,
        )?;
        for (path, bytes) in writes.iter().take(cut) {
            if let Some(bytes) = bytes {
                std::fs::write(path, bytes)?;
            } else {
                std::fs::remove_file(path)?;
            }
        }
    }
    f.run(&preview).expect_success("undo last cut");
    interrupt(&f, 2)?;
    f.run(&preview).expect_success("undo staged change");
    assert_eq!(f.head(), head);
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    interrupt(&f, 3)?;
    f.run(&preview).expect_refusal("already removed");
    assert!(!marker.exists());
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), head);
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    f.run(&["check"])
        .expect_refusal("committed removal")
        .says("is exposed");
    assert_eq!(f.run(&["get", "alice", "token"]).output().trim(), "before");
    Ok(())
}

#[test]
fn unrelated_computed_delivery_changes_are_refused() -> std::io::Result<()> {
    let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") else {
        return Ok(());
    };
    for change in [
        r#"restartUnits = if config.flake.safix.users ? bob then [] else [ "unexpected.service" ]"#,
        r#"sopsKey = if config.flake.safix.users ? bob then null else "unexpected""#,
    ] {
        reject_change(&source, change)?;
    }
    Ok(())
}

fn reject_change(source: &str, change: &str) -> std::io::Result<()> {
    let f = Fixture::new();
    f.write(
        "flake.nix",
        &format!(
            r#"{{
  inputs.safix.url = "path:{source}";
  outputs = {{ self, safix }}: {{
    safix.lib = safix.lib.mkVault {{
      root = self;
      modules = [ ({{ config, ... }}: {{ flake.safix = {{
        users.alice = {{
          recipient = "{}";
          private.other.{change};
        }};
        users.bob = {{ recipient = "{}"; }};
      }}; }}) ];
    }};
  }};
}}"#,
            f.alice, f.bob
        ),
    );
    f.git(&["add", "--force", "flake.nix"]);
    commit(&f);
    assert!(
        harness::confined("nix")
            .current_dir(&f.repo)
            .args(["flake", "lock"])
            .status()?
            .success()
    );
    commit(&f);
    let head = f.head();
    f.run_env(
        &["removeuser", "bob", "--yes"],
        None,
        &[("SAFIX_NIX", "nix")],
    )
    .expect_refusal("unreviewed change")
    .says("other");
    assert_eq!(f.head(), head);
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    Ok(())
}

fn single_references() -> [(&'static str, &'static str, &'static str); 9] {
    [
        (
            "[profiles.default]\nAPI={held_by='bob'}",
            "users.bob.private.api = { };",
            "api",
        ),
        (
            "[profiles.default]\nAPI={held_by='alice',shared_with=['bob']}",
            "users.alice.private.api = { }; users.alice.sharedWith.bob.api = { };",
            "api",
        ),
        (
            "[profiles.default]\nAPI={carried_by=['bob']}",
            "catalogue.api = { }; users.bob.carries.api = { };",
            "api",
        ),
        (
            "[groups.ops]\nmembers=['alice','bob']",
            "groups.ops.members = [ \"alice\" \"bob\" ];",
            "groups.ops.members",
        ),
        (
            "[machines.web]\npending=true\nowner='bob'",
            "machines.web = { pending = true; owner = \"bob\"; };",
            "machines.web.owner",
        ),
        (
            "[machines.web]\npending=true\n[services.api]\nmachines=['web']\nowner='bob'",
            "machines.web.pending = true; services.api = { machines = [ \"web\" ]; owner = \"bob\"; };",
            "services.api.owner",
        ),
        (
            "[organizations.office]\nmanagers=['bob']",
            "organizations.office.managers = [ \"bob\" ];",
            "organizations.office.managers",
        ),
        (
            "recovery_recipients.paper.key='RECOVERY'",
            "users.bob.recoveryRecipients.paper.key = \"RECOVERY\";",
            "paper",
        ),
        (
            "signing_key='SIGNING'",
            "users.bob.signingKey = \"SIGNING\";",
            "signing",
        ),
    ]
}

fn references(source: Option<&str>) -> std::io::Result<()> {
    let f = Fixture::new();
    let key = f.work.join("paper.age");
    harness::mint_identity(&key);
    let recovery = harness::recipient_of(&key);
    let signing = f.signing_key("other").1;
    for (toml, nix, label) in single_references() {
        let file = if let Some(source) = source {
            let text = format!(
                r#"{{
  inputs.safix.url = "path:{source}";
  outputs = {{ self, safix }}: {{
    safix.lib = safix.lib.mkVault {{
      root = self;
      modules = [ {{ flake.safix = {{
        users.alice = {{ recipient = "{}"; }};
        users.bob.recipient = "{}";
        {nix}
      }}; }} ];
    }};
  }};
}}"#,
                f.alice, f.bob
            );
            std::fs::write(
                f.repo.join("flake.nix"),
                text.replace("RECOVERY", &recovery)
                    .replace("SIGNING", signing.trim()),
            )?;
            f.git(&["add", "--force", "flake.nix"]);
            commit(&f);
            if !f.repo.join("flake.lock").exists() {
                assert!(
                    harness::confined("nix")
                        .current_dir(&f.repo)
                        .args(["flake", "lock"])
                        .status()?
                        .success()
                );
            }
            commit(&f);
            "flake.nix"
        } else {
            declare(
                &f,
                &toml
                    .replace("RECOVERY", &recovery)
                    .replace("SIGNING", signing.trim()),
            )?;
            "safix.toml"
        };
        let args = ["removeuser", "bob", "--successor", "alice", "--yes"];
        let result = f
            .run_env(&args, None, &[("SAFIX_NIX", "nix")])
            .expect_success(label);
        if label != "api" {
            result.says(label);
        }
        let text = std::fs::read_to_string(f.repo.join(file))?;
        assert!(
            !text.contains("bob") && !text.contains(&recovery),
            "{label}"
        );
        if label == "api" {
            assert!(text.to_lowercase().contains("api"));
        }
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
    Ok(())
}

#[test]
fn removal_handles_each_reference_alone_in_toml() -> std::io::Result<()> {
    references(None)
}

#[test]
fn removal_handles_each_reference_alone_in_nix() -> std::io::Result<()> {
    let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") else {
        return Ok(());
    };
    references(Some(&source))
}
