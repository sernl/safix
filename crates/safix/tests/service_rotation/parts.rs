use super::{GET, PENDING, PREVIOUS, RECORD, RETIRE, ROTATE, commit, fs, project, token};

#[test]
fn pair_appears_together_only_after_verification() {
    if !super::harness::envelope_or_skip() {
        return;
    }
    let pair = r#"type = "wireguard_private_key"
[profiles.default.TOKEN.generate.files.PEER]
output = "public"
secret = false
[profiles.default.PEER]
held_by = "alice"
"#;
    let f = project(pair, "original", "");
    f.run(&["generate", "--regenerate", "--yes", "alice", "token"])
        .expect_success("seed pair");
    let path = f.repo.join("safix.toml");
    let base = fs::read_to_string(&path).unwrap();
    let configure = |answer: &str| {
        fs::write(
            &path,
            format!(
                r#"{base}
[profiles.default.TOKEN.generate.service]
verify = '''for path in "$old" "$old_peer" "$new" "$new_peer"; do
    value=
    IFS= read -r -d '' value < "$path" || test -n "$value"
    for name in $(compgen -e); do [[ "${{!name}}" != *"$value"* ]] || exit 42; done
    [[ "$BASH_EXECUTION_STRING $*" != *"$value"* ]] || exit 43
    builtin printf %s "$value" >&2
done
echo private-channel >&2
{answer}'''
change = "exit 1"
runtime_inputs = ["coreutils"]
retire = "exit 1"
"#
            ),
        )
        .unwrap();
        commit(&f);
    };
    let public = &["get", "alice", "peer"];
    let original = token(&f, GET);
    let peer = token(&f, public);
    configure("exit 1");
    let denied = f.run(ROTATE).expect_refusal("unverified");
    assert!(denied.combined().contains("private-channel"));
    let pending = token(&f, PENDING);
    let next = token(&f, &["get", "--pending", "alice", "peer"]);
    assert!(token(&f, public) == peer && token(&f, GET) == original);
    assert!(peer != next && original != pending);
    let record = fs::read_to_string(f.repo.join(RECORD)).unwrap();
    assert!(record.contains(r#""version":2"#));
    for value in [&original, &peer, &pending, &next] {
        assert!(!denied.combined().contains(value.trim()) && !record.contains(value.trim()));
    }
    fs::write(
        &path,
        fs::read_to_string(&path)
            .unwrap()
            .replace("PEER", "ANOTHER"),
    )
    .unwrap();
    commit(&f);
    f.run(PENDING)
        .expect_refusal("part renamed during rotation");
    configure("echo both");
    f.run(ROTATE).expect_success("promote");
    assert!(token(&f, public) == next && token(&f, GET) == pending);
    assert!(token(&f, PREVIOUS).eq(&original));
    assert!(token(&f, &["get", "--previous", "alice", "peer"]).eq(&peer));
    f.run(RETIRE).expect_refusal("unconfirmed retirement");
    configure("echo new");
    f.run(RETIRE).expect_success("retired");
    assert!(!f.repo.join(RECORD).exists());
}
