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
    f.run(&["check"]).expect_success("fully replaced");
    Ok(())
}
