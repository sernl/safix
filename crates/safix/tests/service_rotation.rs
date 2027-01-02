//! Exercise the service protocol against a loopback token issuer and disposable SQL servers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod harness;
#[path = "service_rotation/parts.rs"]
mod parts;
#[path = "service_rotation/sql.rs"]
mod sql;

use harness::Fixture;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::time::{Duration, Instant};

const ROTATE: &[&str] = &["rotate", "alice", "token"];
const TIMER: &[&str] = &["rotate", "--due", "--yes"];
const RETIRE: &[&str] = &["rotate", "--retire", "alice", "token"];
const ABANDON: &[&str] = &["rotate", "--abandon", "alice", "token"];
const GET: &[&str] = &["get", "alice", "token"];
const PENDING: &[&str] = &["get", "--pending", "alice", "token"];
const PREVIOUS: &[&str] = &["get", "--previous", "alice", "token"];
const STAMP: &str = "state/safix/definitions/alice/token.stamps";
const RECORD: &str = "state/safix/definitions/alice/token.safix-rotation";

fn commit(f: &Fixture) {
    f.git(&["add", "-A"]);
    f.git(&["commit", "-qm", "fixture", "--allow-empty"]);
}

fn project(generate: &str, seed: &str, format: &str) -> Fixture {
    let f = Fixture::new();
    let path = f.repo.join("safix.toml");
    let base = format!(
        r#"[project]
name = "example"
revision = "1.0"
[users.alice]
recipient = "{}"
[rotation.hourly]
every = "1h"
[profiles.default.TOKEN]
held_by = "alice"
rotation = "hourly"
{format}
"#,
        f.alice
    );
    fs::write(&path, &base).unwrap();
    commit(&f);
    f.run(&["fix", "--yes"]).expect_success("policy");
    commit(&f);
    if !seed.is_empty() {
        f.run_env(&["set", "alice", "token"], Some(seed), &[])
            .expect_success("seed");
        if format.contains("age") {
            f.run(&["fix", "--yes"])
                .expect_success("record raw age audience");
        }
        assert!(f.repo.join(STAMP).exists());
        fs::write(f.repo.join(STAMP), "v1 created=1 updated=1\n").unwrap();
    }
    fs::write(&path, base + generate).unwrap();
    commit(&f);
    f
}

fn http(endpoint: &str, overlap: bool, network: bool) -> String {
    let request = |op: &str| {
        format!(
            r#"{{ cat "$old"; printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{endpoint}/{op}"#
        )
    };
    let retire = if overlap {
        format!("retire = '''{}'''", request("retire"))
    } else {
        String::new()
    };
    format!(
        r#"type = "hex"
[profiles.default.TOKEN.generate]
bytes = 32
[profiles.default.TOKEN.generate.service]
network = {network}
unattended = true
runtime_inputs = ["curl", "coreutils"]
verify = '''{}'''
change = '''{}'''
{retire}
"#,
        request("verify"),
        request("change")
    )
}

struct Api {
    socket: TcpListener,
    active: Vec<String>,
    overlap: bool,
    changes: usize,
    retirements: usize,
}

impl Api {
    fn new(overlap: bool) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            active: vec!["original".to_owned()],
            overlap,
            changes: 0,
            retirements: 0,
        }
    }
    fn project(&self, format: &str) -> Fixture {
        project(
            &http(
                &self.socket.local_addr().unwrap().to_string(),
                self.overlap,
                true,
            ),
            "original",
            format,
        )
    }
    fn request(&mut self, stream: &mut TcpStream) -> &str {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let op = line.split_whitespace().nth(1).unwrap();
        let mut size = None;
        loop {
            let mut header = String::new();
            assert!(reader.read_line(&mut header).unwrap() > 0);
            if header == "\r\n" {
                break;
            }
            if let Some(n) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                size = Some(n.trim().parse::<usize>().unwrap());
            }
        }
        let mut data = vec![0; size.unwrap()];
        reader.read_exact(&mut data).unwrap();
        if op == "/checkpoint" {
            return "ok";
        }
        if op == "/issue" {
            assert!(self.active.iter().any(|s| s.as_bytes() == data));
            self.changes = self.changes.saturating_add(1);
            self.active.push(format!("issued-{}", self.changes));
            return self.active.last().unwrap();
        }
        let (old, new) = std::str::from_utf8(&data)
            .unwrap()
            .split_once('\n')
            .unwrap();
        let accepts = |token: &str| self.active.iter().any(|s| s == token);
        let pair = (accepts(old), accepts(new));
        match (op, pair) {
            ("/verify", (false, false)) if old.is_empty() && self.active.is_empty() => "none",
            ("/create", (false, false)) if old.is_empty() && self.active.is_empty() => {
                self.active.push(new.to_owned());
                self.changes = self.changes.saturating_add(1);
                "created"
            }
            ("/verify", (true, true)) => "both",
            ("/verify", (true, false)) => "old",
            ("/verify", (false, true)) => "new",
            ("/change", (true, false)) => {
                if !self.overlap {
                    self.active.clear();
                }
                self.active.push(new.to_owned());
                self.changes = self.changes.saturating_add(1);
                "changed"
            }
            ("/retire", (true, true)) => {
                self.active.retain(|s| s != old);
                self.retirements = self.retirements.saturating_add(1);
                "retired"
            }
            _ => panic!("invalid operation or neither credential works"),
        }
    }
    // Hold a real HTTP response until safix has died. The restart gets no
    // success indication from the old script, only the server's actual state.
    fn run(&mut self, f: &Fixture, args: &[&str], kill_at: Option<usize>) {
        self.drive(f, args, kill_at, true);
    }
    fn run_refused(&mut self, f: &Fixture, args: &[&str]) {
        self.drive(f, args, None, false);
    }
    fn drive(&mut self, f: &Fixture, args: &[&str], kill_at: Option<usize>, success: bool) {
        self.execute(f, args, kill_at, success, false);
    }
    fn execute(
        &mut self,
        f: &Fixture,
        args: &[&str],
        kill_at: Option<usize>,
        success: bool,
        publication: bool,
    ) {
        let mut command = f.command(args);
        if publication {
            command
                .env("SAFIX_GIT", harness::git_shim())
                .env("SAFIX_SHIM_GIT", harness::real_git())
                .env(
                    "SAFIX_GIT_SHIM_BARRIER",
                    self.socket.local_addr().unwrap().to_string(),
                );
        }
        self.serve(f, command, kill_at, success);
    }
    fn serve(
        &mut self,
        f: &Fixture,
        mut command: std::process::Command,
        kill_at: Option<usize>,
        success: bool,
    ) {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut count = 0_usize;
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(45));
            match self.socket.accept() {
                Ok((mut stream, _)) => {
                    let result = self.request(&mut stream);
                    count = count.saturating_add(1);
                    if Some(count) == kill_at {
                        f.run(ROTATE)
                            .expect_refusal("exclusive checkout")
                            .says("Another rotation");
                        child.kill().unwrap();
                        child.wait().unwrap();
                        return;
                    }
                    write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{result}",result.len()).unwrap();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() == success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(kill_at.is_none());
    }
}

fn token(f: &Fixture, args: &[&str]) -> String {
    f.run(args).expect_success("credential read").output()
}

#[test]
fn token_change_resumes_at_every_service_observation() {
    if !harness::envelope_or_skip() {
        return;
    }
    for overlap in [false, true] {
        for step in 1..=3 {
            let mut api = Api::new(overlap);
            let f = api.project("");
            api.run(&f, TIMER, Some(step));
            let pending = token(&f, PENDING);
            assert!(api.active.contains(&token(&f, GET)) || api.active.contains(&pending));
            f.run(&["fix", "--yes"])
                .expect_success("unchanged audience");
            f.run(RETIRE).expect_refusal("premature retirement");
            api.run(&f, TIMER, None);
            assert!(token(&f, GET) == pending && api.active.contains(&pending));
            assert_eq!(api.changes, 1);
            f.run(PENDING)
                .expect_refusal("no pending credential after promotion");
            let stamp = fs::read(f.repo.join(STAMP)).unwrap();
            assert_ne!(stamp, b"v1 created=1 updated=1\n");
            api.run(&f, TIMER, None);
            assert_eq!(api.retirements, 0);
            if overlap {
                assert!(api.active.contains(&token(&f, PREVIOUS)));
                api.run(&f, RETIRE, Some(step));
                api.run(&f, if step == 1 { RETIRE } else { TIMER }, None);
                assert_eq!(api.retirements, 1);
                assert_eq!(fs::read(f.repo.join(STAMP)).unwrap(), stamp);
            }
            assert!(api.active.eq(&[pending]));
            assert!(!f.repo.join(RECORD).exists());
            f.run(PREVIOUS).expect_refusal("no retired credential");
            assert_eq!(f.git(&["status", "--porcelain"]), "");
        }
    }
}

#[test]
fn missing_service_tool_stops_before_preparing_a_credential() {
    if !harness::envelope_or_skip() {
        return;
    }
    let f = project(
        r#"type = "hex"
[profiles.default.TOKEN.generate.service]
unattended = true
verify = "echo old"
change = "exit 1"
runtime_inputs = ["safix-absent-service-tool"]
"#,
        "original",
        "",
    );
    let head = f.git(&["rev-parse", "HEAD"]);
    f.run(TIMER)
        .expect_refusal("missing tool")
        .says("safix-absent-service-tool");
    assert_eq!(head, f.git(&["rev-parse", "HEAD"]));
    assert!(!f.repo.join(RECORD).exists());
}

#[test]
fn denied_network_leaves_a_recoverable_pending_value() {
    if !harness::envelope_or_skip() {
        return;
    }
    let api = Api::new(false);
    let f = project(
        &http(&api.socket.local_addr().unwrap().to_string(), false, false),
        "original",
        "",
    );
    f.run(ROTATE)
        .expect_refusal("network denied")
        .says("Unknown service state");
    assert!(api.socket.accept().is_err());
    let candidate = token(&f, PENDING);
    assert!(api.active.contains(&token(&f, GET)) && !api.active.contains(&candidate));
    let path = f.repo.join(RECORD);
    let bytes = fs::read_to_string(&path).unwrap();
    assert!(!bytes.contains(&candidate));
    fs::write(path, bytes.replace("pending", "previous")).unwrap();
    f.run(ROTATE).expect_refusal("uncommitted rotation record");
}

#[test]
fn diagnostics_mask_both_credentials_and_reads_require_a_reason() {
    if !harness::envelope_or_skip() {
        return;
    }
    let f = project(
        r#"type = "hex"
[profiles.default.TOKEN.generate.service]
verify = 'echo unavailable >&2; cat "$old" "$new" >&2; exit 1'
change = "exit 1"
"#,
        "short",
        r#"format = "age""#,
    );
    let denied = f.run(ROTATE).expect_refusal("unknown service state");
    denied.says("unavailable");
    let refused = f.run_env(PENDING, None, &[("CLAUDECODE", "1")]);
    assert!(!refused.succeeded() && refused.stdout.is_empty());
    let allowed = f
        .run_env(
            &[
                "get",
                "--pending",
                "--reason",
                "restore access",
                "alice",
                "token",
            ],
            None,
            &[("CLAUDECODE", "1")],
        )
        .expect_success("read pending")
        .output();
    let log = fs::read_to_string(f.work.join(".local/state/safix/access.jsonl")).unwrap();
    assert!(log.contains("restore access") && log.contains("reason_required"));
    for secret in ["short", &allowed] {
        assert!(!denied.combined().contains(secret) && !log.contains(secret));
    }
    let config = f.repo.join("safix.toml");
    let edit = fs::read_to_string(&config)
        .unwrap()
        .replace("unavailable", "offline");
    fs::write(config, edit).unwrap();
    commit(&f);
    f.run(ROTATE)
        .expect_refusal("corrected script still cannot reach the service")
        .says("offline")
        .says("Unknown service state");
    assert!(token(&f, PENDING).eq(&allowed));
}

#[test]
fn failed_commit_keeps_local_edits_and_retries_only_the_pending_value() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(false);
    let f = api.project("");
    api.run(&f, ROTATE, Some(2));
    let pending = token(&f, PENDING);
    let lock = f.repo.join(".git/index.lock");
    fs::write(&lock, "held").unwrap();
    api.run_refused(&f, TIMER);
    assert!(f.repo.join(".git/safix-rotation.json").exists());
    fs::remove_file(lock).unwrap();
    f.git(&["commit", "--allow-empty", "-qm", "unrelated change"]);
    let stamp = f.repo.join(STAMP);
    let partial = fs::read(&stamp).unwrap();
    fs::write(&stamp, "unrelated edit").unwrap();
    f.run(TIMER).expect_refusal("unrelated edit");
    assert_eq!(fs::read(&stamp).unwrap(), b"unrelated edit");
    fs::write(stamp, partial).unwrap();
    // Die again after Git restores the index but before file repair.
    api.execute(&f, TIMER, Some(1), false, true);
    assert!(f.repo.join(".git/safix-rotation.json").exists());
    api.run(&f, TIMER, None);
    assert!(token(&f, GET) == pending && api.active == [pending]);
    assert_eq!(api.changes, 1);
}

fn issuance(api: &Api) -> String {
    let endpoint = api.socket.local_addr().unwrap();
    format!(
        r#"type = "command"
[profiles.default.TOKEN.generate]
network = true
runtime_inputs = ["curl"]
command = '''curl -fsS --max-time 5 --data-binary @- http://{endpoint}/issue < "$old"'''
[profiles.default.TOKEN.generate.service]
network = true
runtime_inputs = ["curl", "coreutils"]
verify = '''{{ cat "$old"; printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{endpoint}/verify'''
retire = '''{{ cat "$old"; printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{endpoint}/retire'''
"#
    )
}

#[test]
fn server_issued_token_survives_a_lost_issue_reply() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(true);
    let f = project(&issuance(&api), "original", "");
    api.run(&f, TIMER, Some(1));
    assert!(!f.repo.join(RECORD).exists() && api.active.contains(&token(&f, GET)));
    api.run(&f, TIMER, Some(2));
    let saved = token(&f, PENDING);
    api.run(&f, TIMER, None);
    assert!(token(&f, GET) == saved && api.active.contains(&saved));
    assert_eq!(api.changes, 2, "a stored candidate must never be reissued");
    api.run(&f, RETIRE, None);
    assert!(api.active.len() == 2 && !api.active.iter().any(|s| s == "original"));
}

#[test]
fn refused_pending_commit_never_contacts_the_service() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(false);
    let f = api.project("");
    for _ in 0..2 {
        f.run_env(
            ROTATE,
            None,
            &[
                ("SAFIX_GIT", harness::git_shim()),
                ("SAFIX_SHIM_GIT", &harness::real_git()),
                ("SAFIX_GIT_SHIM_REFUSE_ROOT", f.repo.to_str().unwrap()),
            ],
        )
        .expect_refusal("no pending commit")
        .says("Git refused the rotation commit");
        assert!(api.socket.accept().is_err());
        assert!(api.active.contains(&token(&f, GET)));
    }
    api.run(&f, TIMER, None);
    assert_eq!(api.changes, 1);
    assert!(api.active.contains(&token(&f, GET)));
}

#[test]
fn kill_at_each_checkout_index_and_commit_boundary() {
    if !harness::envelope_or_skip() {
        return;
    }
    // Each publication has three barriers: checkout, index and HEAD.
    // Service calls between them are separate barriers, including issuance.
    for (overlap, issued) in [(false, false), (true, false), (true, true)] {
        let (steps, committed_pending, promotion) = if issued {
            ([2, 3, 4, 6, 7, 8], 4, 6)
        } else {
            ([1, 2, 3, 7, 8, 9], 3, 7)
        };
        for (step, retirement) in steps.into_iter().zip([2, 3, 4, 7, 8, 9]) {
            let mut api = Api::new(overlap);
            let f = if issued {
                project(&issuance(&api), "original", "")
            } else {
                api.project("")
            };
            api.execute(&f, TIMER, Some(step), false, true);
            f.git(&[
                "commit",
                "--allow-empty",
                "-qm",
                "another commit",
                "--",
                "safix.toml",
            ]);
            let committed = api.active.clone();
            api.run(&f, TIMER, None);
            let current = token(&f, GET);
            assert!(api.active.contains(&current) && current != "original");
            if step >= promotion || (issued && step == committed_pending) {
                assert!(api.active.eq(&committed));
            }
            assert_eq!(
                api.changes,
                if issued && step < committed_pending {
                    2
                } else {
                    1
                }
            );
            if overlap {
                assert!(token(&f, PREVIOUS).eq("original"));
                api.execute(&f, RETIRE, Some(retirement), false, true);
                api.run(&f, if retirement < 4 { RETIRE } else { TIMER }, None);
                assert_eq!(api.retirements, 1);
                assert!(
                    !api.active.iter().any(|s| s == "original") && api.active.contains(&current)
                );
            }
            assert!(!f.repo.join(RECORD).exists());
            assert_eq!(f.git(&["status", "--porcelain"]), "");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs bubblewrap with user namespaces and a private tmpfs"]
fn full_object_store_after_password_change() {
    let mut api = Api::new(false);
    let f = api.project("");
    api.run(&f, TIMER, Some(2));
    let pending = token(&f, PENDING);
    let dir = f.work.join("full");
    fs::create_dir(&dir).unwrap();
    let mut command = f.command(TIMER);
    command
        .env("SAFIX_GIT", harness::git_shim())
        .env("SAFIX_SHIM_GIT", harness::real_git())
        .env("SAFIX_GIT_SHIM_FULL", &dir);
    api.serve(&f, command, None, false);
    assert!(dir.join("enospc").exists());
    api.run(&f, TIMER, None);
    assert_eq!(api.changes, 1);
    assert!(token(&f, GET) == pending && api.active == [pending]);
}

#[test]
fn flake_cascades_once_and_only_after_promotion() {
    use harness::ALICE_FILE;
    use serde_json::json;
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(true);
    let mut f = Fixture::new();
    f.make_sops_file(ALICE_FILE, &["token", "copy"]);
    api.active = vec!["fixture-value-for-token".to_owned()];
    let request = |op: &str| {
        format!(
            r#"{{ cat "$old"; printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{}/{op}"#,
            api.socket.local_addr().unwrap()
        )
    };
    f.seed_generator("token", ALICE_FILE, &[], &json!({
        "script":"", "type":"hex", "options":{"bytes":32}, "prompts":{}, "files":{}, "dependencies":[], "share":false,
        "network":false,"runtimeInputs":[],"service":{"network":true,"runtimeInputs":["coreutils","curl"],
        "verify":request("verify"),"change":request("change"),"retire":request("retire")}
    }));
    f.seed_generator("copy",ALICE_FILE,&[],&json!({
        "script":"cat \"$in/token/token\" > \"$out/copy\"", "prompts":{},"files":{},"dependencies":["token"],"share":false,
        "network":false,"runtimeInputs":["coreutils"]
    }));
    let regenerate = &["generate", "--regenerate", "--yes", "alice", "token"];
    api.run(&f, regenerate, Some(2));
    let candidate = token(&f, PENDING);
    let copy = &["get", "alice", "copy"];
    assert!(token(&f, copy).eq("fixture-value-for-copy"));
    let head = f.git(&["rev-parse", "HEAD"]);
    f.run(&["rotate", "--due", "--dry-run"])
        .expect_success("pending dry run")
        .says("copy");
    assert_eq!(head, f.git(&["rev-parse", "HEAD"]));
    api.run(&f, TIMER, None);
    assert!(token(&f, copy) == candidate && token(&f, GET) == candidate);
    let promoted = f.git(&["rev-parse", "HEAD"]);
    api.run(&f, TIMER, None);
    api.run(&f, regenerate, None);
    assert_eq!(promoted, f.git(&["rev-parse", "HEAD"]));
    api.run(&f, RETIRE, None);
    assert!(api.active.eq(&[candidate]));
}

#[test]
fn pending_credentials_block_replacement_and_changed_placement() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(false);
    let f = api.project("");
    api.run(&f, ROTATE, Some(2));
    let pending = token(&f, PENDING);
    let source = f.scratch("replacement.env");
    fs::write(&source, "TOKEN=replacement\n").unwrap();
    f.run(&["import", "alice", source.to_str().unwrap(), "--declare"])
        .expect_success("import skips a held value")
        .says("held with a different value, left alone");
    assert!(token(&f, GET) == "original" && token(&f, PENDING) == pending);
    f.set("alice", "token", "replacement").expect_refusal("set");
    f.run(&["prune", "--yes"]).expect_success("unrelated prune");
    let config = f.repo.join("safix.toml");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        original
            .split_once("[profiles.default.TOKEN.generate.service]")
            .unwrap()
            .0,
    )
    .unwrap();
    commit(&f);
    f.run(ROTATE)
        .expect_refusal("removed service")
        .says("generate.service")
        .says("alice token");
    fs::write(&config, original.replace(&f.alice, &f.bob)).unwrap();
    commit(&f);
    f.run(ROTATE).expect_refusal("changed readers");
    f.run(PENDING).expect_refusal("changed readers");
    let moved = original.replace("type = \"hex\"", "format = \"age\"\ntype = \"hex\"");
    fs::write(&config, moved).unwrap();
    commit(&f);
    f.run(ROTATE).expect_refusal("changed placement");
    f.run(PENDING).expect_refusal("changed placement");
    assert!(api.socket.accept().is_err());
    fs::write(config, original).unwrap();
    commit(&f);
    api.run(&f, TIMER, None);
    assert!(api.active == [pending] && api.changes == 1);
}

#[test]
fn one_password_needs_consent_but_a_timer_can_finish_pending_work() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = Api::new(false);
    let script = http(&api.socket.local_addr().unwrap().to_string(), false, true)
        .replace("unattended = true\n", "");
    let f = project(&script, "original", "");
    f.run(&["rotate", "--due", "--dry-run"])
        .expect_success("inspect unattended change")
        .says("safix rotate alice token");
    f.run(TIMER)
        .expect_success("skip unattended change")
        .says("safix rotate alice token");
    assert!(!f.repo.join(RECORD).exists() && api.socket.accept().is_err());
    api.run(&f, ROTATE, Some(2));
    let pending = token(&f, PENDING);
    api.run(&f, TIMER, None);
    assert!(api.active == [pending] && api.changes == 1);
}

#[test]
fn abandoned_rotation_survives_a_kill_during_verification_or_publication() {
    if !harness::envelope_or_skip() {
        return;
    }
    for step in 1..=4 {
        let mut api = Api::new(false);
        let f = api.project("");
        api.run(&f, ROTATE, Some(1));
        let stamp = fs::read(f.repo.join(STAMP)).unwrap();
        api.execute(&f, ABANDON, Some(step), false, true);
        api.run(&f, ABANDON, None);
        assert!(token(&f, GET) == "original" && api.changes == 0);
        assert_eq!(fs::read(f.repo.join(STAMP)).unwrap(), stamp);
        assert!(!f.repo.join(RECORD).exists());
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
}

#[test]
fn abandon_only_when_the_service_accepts_the_old_credential_alone() {
    if !harness::envelope_or_skip() {
        return;
    }
    for overlap in [false, true] {
        let mut api = Api::new(overlap);
        let f = api.project("");
        api.run(&f, ROTATE, Some(1));
        let stamp = fs::read(f.repo.join(STAMP)).unwrap();
        f.run(&["list", "alice"])
            .expect_success("list pending")
            .says("safix rotate alice token");
        f.run(&["check"])
            .expect_refusal("incomplete change")
            .says("pending")
            .says("safix rotate alice token");
        api.run(&f, ABANDON, None);
        assert!(token(&f, GET) == "original" && api.changes == 0);
        assert_eq!(fs::read(f.repo.join(STAMP)).unwrap(), stamp);
        f.run(PENDING).expect_refusal("abandoned");
        api.run(&f, ROTATE, Some(2));
        let pending = token(&f, PENDING);
        api.run_refused(&f, ABANDON);
        assert!(token(&f, PENDING).eq(&pending));
        api.run(&f, TIMER, None);
        if overlap {
            let notice = f.repo.join(".git/notice");
            let command = serde_json::json!(["/bin/sh", "-c", "cat > \"$1\"", "notify", notice]);
            api.run(
                &f,
                &["rotate", "--due", "--yes", "--notify", &command.to_string()],
                None,
            );
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(notice).unwrap()).unwrap();
            assert_eq!(
                report
                    .pointer("/entries/0/next")
                    .and_then(serde_json::Value::as_str),
                Some("safix rotate --retire alice token")
            );
            assert_eq!(api.retirements, 0);
            f.run(&["check"])
                .expect_success("normal overlap")
                .says("safix rotate --retire alice token");
            f.run(&["list", "alice"])
                .expect_success("list previous")
                .says("safix rotate --retire alice token");
            f.run(ABANDON)
                .expect_refusal("cannot abandon a previous credential");
            api.run(&f, RETIRE, None);
        }
    }
}

#[test]
fn fix_changes_both_audiences_and_partial_commits_name_the_missing_file() {
    if !harness::envelope_or_skip() {
        return;
    }
    for format in ["", r#"format = "age""#] {
        let mut api = Api::new(true);
        let f = api.project(format);
        api.run(&f, ROTATE, None);
        let previous = token(&f, PREVIOUS);
        let config = f.repo.join("safix.toml");
        let original = fs::read_to_string(&config).unwrap();
        fs::write(
            &config,
            format!(
                "{original}\n[users.alice.recovery_recipients.paper]\nkey = '{}'\n",
                f.bob
            ),
        )
        .unwrap();
        commit(&f);
        f.run(&["fix", "--yes"])
            .expect_success("change both audiences");
        let changed = f.git(&["diff", "--name-only"]);
        let entry = changed
            .lines()
            .find(|p| {
                *p != ".sops.yaml"
                    && matches!(
                        std::path::Path::new(p).extension().and_then(|s| s.to_str()),
                        Some("age" | "yaml")
                    )
            })
            .unwrap();
        assert!(changed.lines().any(|p| p == RECORD));
        let (first, second) = if format.is_empty() {
            (entry, RECORD)
        } else {
            (RECORD, entry)
        };
        f.git(&["commit", "-qm", "partial review", "--", first]);
        f.run(RETIRE).expect_refusal("partial rewrap").says(second);
        commit(&f);
        assert!(token(&f, PREVIOUS).eq(&previous));
        api.run(&f, RETIRE, None);
    }
}

#[test]
fn first_credential_survives_each_lost_reply_without_retention() {
    if !harness::envelope_or_skip() {
        return;
    }
    for step in 1..=3 {
        let mut api = Api::new(true);
        api.active.clear();
        let endpoint = api.socket.local_addr().unwrap();
        let request = |op: &str| {
            format!(
                r#"test -z "${{old+x}}" && {{ printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{endpoint}/{op}"#
            )
        };
        let f = project(
            &format!(
                r#"type = "hex"
[profiles.default.TOKEN.generate.service]
runtime_inputs = ["curl", "coreutils"]
network = true
verify = '''{}'''
create = '''{}'''
change = "exit 1"
retire = "exit 1"
"#,
                request("verify"),
                request("create")
            ),
            "",
            "",
        );
        api.run(&f, ROTATE, Some(step));
        f.run(GET).expect_refusal("unpromoted first credential");
        let pending = token(&f, PENDING);
        assert!(!f.repo.join(STAMP).exists());
        api.run_refused(&f, ABANDON);
        assert!(token(&f, PENDING).eq(&pending));
        api.run(&f, ROTATE, None);
        assert!(token(&f, GET).eq(&pending));
        assert_eq!(api.changes, 1);
        assert!(api.active.contains(&pending));
        f.run(PREVIOUS)
            .expect_refusal("first credential has no previous value");
    }
}

#[test]
fn empty_login_without_creation_never_enters_the_service() {
    let f = project(
        r#"type = "hex"
[profiles.default.TOKEN.generate.service]
verify = "echo none"
change = "exit 1"
"#,
        "",
        "",
    );
    f.run(ROTATE)
        .expect_refusal("cannot initialize without create")
        .says("safix set");
    assert!(!f.repo.join(RECORD).exists());
}
