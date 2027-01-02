//! The grammar every parser, help text and completion reads, held to the
//! shipped binary.
//!
//! `src/grammar.rs` is compiled here a second time, so the table this suite
//! reads is the table the binary was built from rather than a copy of it.

mod completion;
#[path = "../src/grammar.rs"]
mod grammar;
mod harness;

use std::path::{Path, PathBuf};
use std::process::Stdio;

use completion::{Project, script, terminal};

use grammar::{Flag, Form, Grammar, Kind};

/// The refusals that mean an argument list was not parsed.
const PARSE_REFUSALS: [&str; 4] = [
    "safix::usage",
    "safix::unknown_option",
    "safix::option_needs_value",
    "safix::host_needs_hostname",
];

/// Every tool the runtime reaches through an override, each pointed at the
/// stub so a parsed run reaches no real program.
const TOOL_OVERRIDES: [&str; 10] = [
    "SAFIX_NIX",
    "SAFIX_GIT",
    "SAFIX_SOPS",
    "SAFIX_AGE",
    "SAFIX_AGE_KEYGEN",
    "SAFIX_GPG",
    "SAFIX_GPGCONF",
    "SAFIX_SSH_TO_AGE",
    "SAFIX_SYSTEMCTL",
    "SAFIX_TEST_NOTHING",
];

/// A value a slot or a flag's value can take in an accepted invocation.
fn placeholder(kind: Kind) -> String {
    match kind {
        Kind::User | Kind::UserOrEntry => "alice".to_owned(),
        Kind::Entry => "api-token".to_owned(),
        Kind::Target => grammar::TARGETS
            .first()
            .copied()
            .unwrap_or_default()
            .to_owned(),
        Kind::Mapping => "mapping".to_owned(),
        Kind::Policy => "monthly".to_owned(),
        Kind::Machine => "machine".to_owned(),
        Kind::Group => "group".to_owned(),
        Kind::Subject => "subject".to_owned(),
        Kind::Words(words) => words.first().copied().unwrap_or_default().to_owned(),
        Kind::Path => "placeholder-path".to_owned(),
        Kind::Profile => "default".to_owned(),
        Kind::Scope => "scope".to_owned(),
        Kind::Command => "true".to_owned(),
        Kind::Free => "placeholder".to_owned(),
    }
}

/// One flag as an accepted invocation spells it, twice when it repeats.
fn spelled(flag: &Flag) -> Vec<String> {
    let once: Vec<String> = match flag.value {
        None => vec![flag.spelling.to_owned()],
        Some(kind) if flag.joined => vec![format!("{}{}", flag.spelling, placeholder(kind))],
        Some(Kind::Free) if flag.spelling == "--jobs" => vec![flag.spelling.to_owned(), "2".into()],
        Some(Kind::Free) if flag.spelling == "--notify" => {
            vec![flag.spelling.to_owned(), r#"["/bin/true"]"#.into()]
        }
        Some(Kind::Free) if flag.spelling == "--fetch" => {
            vec![
                flag.spelling.to_owned(),
                "https://updates.example.org".into(),
            ]
        }
        Some(Kind::Free) if matches!(flag.spelling, "--every" | "--max-age") => {
            vec![flag.spelling.to_owned(), "1h".into()]
        }
        Some(kind) => vec![flag.spelling.to_owned(), placeholder(kind)],
    };
    if flag.repeatable {
        once.iter().chain(once.iter()).cloned().collect()
    } else {
        once
    }
}

/// An invocation of one form with every offered flag and every slot filled.
fn witness(verb: &Grammar, form: &Form) -> Vec<String> {
    let flags: Vec<String> = form
        .flags
        .iter()
        .filter(|flag| flag.offered)
        .flat_map(spelled)
        .collect();
    let mut slots: Vec<String> = Vec::new();
    for slot in form.slots {
        if *slot == Kind::Command {
            slots.push("--".to_owned());
        }
        slots.push(placeholder(*slot));
    }
    if form.repeats_last
        && let Some(last) = form.slots.last()
    {
        slots.push(placeholder(*last));
    }
    let mut words = vec![verb.name.to_owned()];
    if form.flags_first {
        words.extend(flags);
        words.extend(slots);
    } else {
        words.extend(slots);
        words.extend(flags);
    }
    words
}

/// The binary, run in `directory` with nothing it could reach but the stub.
fn probe(directory: &Path, stub: &Path, words: &[String]) -> (Option<i32>, String) {
    let mut command = harness::confined(harness::safix());
    command
        .args(words)
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("PATH", directory.join("empty-path"))
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .env("XDG_DATA_HOME", directory.join("data"))
        .env("XDG_STATE_HOME", directory.join("state"))
        .env("XDG_CACHE_HOME", directory.join("cache"))
        .env("TMPDIR", directory)
        .env("SAFIX_STAGING_DIR", directory.join("staging"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for variable in TOOL_OVERRIDES {
        command.env(variable, stub);
    }
    match command.output() {
        Ok(output) => (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ),
        Err(cause) => (None, format!("could not spawn the command: {cause}")),
    }
}

/// The parse refusal a run ended with, if it ended with one.
fn parse_refusal(stderr: &str) -> Option<&'static str> {
    PARSE_REFUSALS
        .into_iter()
        .find(|code| stderr.lines().any(|line| line.trim() == *code))
}

/// A directory of the suite's own, with a stub that refuses everything.
fn sandbox(name: &str) -> std::io::Result<PathBuf> {
    let directory =
        std::env::temp_dir().join(format!("safix-completions-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(directory.join("empty-path"))?;
    script(&directory.join("stub"), "#!/bin/sh\nexit 97\n")?;
    Ok(directory)
}

/// Every flag the table holds for a verb is accepted by that verb's parser.
///
/// One invocation per form, with every offered flag of the form once (twice
/// when it repeats) and every slot filled, run where there is no repository and
/// every tool is a stub: a form whose run ends anywhere but at a parse refusal
/// was parsed.
#[test]
fn every_tabled_flag_is_accepted_by_its_verb() {
    let directory = sandbox("probe").expect("the sandbox cannot be made");
    let stub = directory.join("stub");
    let mut refused = Vec::new();
    for verb in grammar::ALL {
        for form in verb.forms {
            let words = witness(verb, form);
            let (code, stderr) = probe(&directory, &stub, &words);
            if code.is_none() || parse_refusal(&stderr).is_some() {
                refused.push(format!(
                    "`safix {}` ({}, form {:?}) ended {code:?}:\n{stderr}",
                    words.join(" "),
                    verb.summary,
                    verb.form
                ));
            }
        }
    }
    for global in grammar::GLOBALS {
        let words: Vec<String> = match global.value {
            Some(kind) => vec![
                global.spelling.to_owned(),
                placeholder(kind),
                "list".to_owned(),
            ],
            None => vec![global.spelling.to_owned()],
        };
        let (code, stderr) = probe(&directory, &stub, &words);
        if code.is_none() || parse_refusal(&stderr).is_some() {
            refused.push(format!(
                "`safix {}` ended {code:?}:\n{stderr}",
                words.join(" ")
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        refused.is_empty(),
        "tabled flags the parser refuses:\n{}",
        refused.join("\n")
    );
}

/// The probe recognises a parse refusal when one happens.
#[test]
fn the_probe_sees_an_unknown_flag() {
    let directory = sandbox("negative").expect("the sandbox cannot be made");
    let stub = directory.join("stub");
    let (_, stderr) = probe(
        &directory,
        &stub,
        &["generate".to_owned(), "--not-a-flag".to_owned()],
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(parse_refusal(&stderr), Some("safix::usage"), "{stderr}");
}

/// `completions` with no shell, or one it has no script for, is the usage
/// refusal.
#[test]
fn completions_without_a_shell_is_a_usage_refusal() {
    let directory = sandbox("usage").expect("the sandbox cannot be made");
    let stub = directory.join("stub");
    for words in [vec!["completions"], vec!["completions", "tcsh"]] {
        let words: Vec<String> = words.into_iter().map(str::to_owned).collect();
        let (code, stderr) = probe(&directory, &stub, &words);
        assert_eq!(code, Some(1), "{words:?}: {stderr}");
        assert_eq!(
            parse_refusal(&stderr),
            Some("safix::usage"),
            "{words:?}: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// Verbs come from the grammar alone: no repository, no evaluation.
#[test]
fn verbs_complete_outside_any_repository() {
    let project = Project::new("outside").expect("the project cannot be made");
    let outside = project.directory.join("elsewhere");
    std::fs::create_dir_all(&outside).expect("the directory cannot be made");
    let output = harness::confined(harness::safix())
        .args(["completions", "--candidates", "--", "safix", "ro"])
        .current_dir(&outside)
        .env_clear()
        .env("HOME", &outside)
        .env("SAFIX_NIX", project.directory.join("nix"))
        .output()
        .expect("the binary cannot be run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let values: Vec<&str> = stdout
        .lines()
        .map(|line| line.split('\t').next().unwrap_or_default())
        .collect();
    assert_eq!(values, ["rotate", "rotation"], "{stdout}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        project.evaluations(),
        0,
        "a verb was completed by evaluating"
    );
}

/// The card session word is internal: no verb is named by it, completion does
/// not offer it for `_` or `__`, and help does not mention it.
#[test]
fn the_card_session_word_is_offered_nowhere() {
    assert!(
        grammar::ALL
            .iter()
            .all(|verb| verb.name != grammar::CARD_SESSION),
        "a verb is named by the internal word"
    );
    let project = Project::new("internal").expect("the project cannot be made");
    for prefix in ["_", "__"] {
        let output = harness::confined(harness::safix())
            .args(["completions", "--candidates", "--", "safix", prefix])
            .current_dir(&project.directory)
            .env_clear()
            .env("HOME", &project.directory)
            .env("SAFIX_NIX", project.directory.join("nix"))
            .output()
            .expect("the binary cannot be run");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "",
            "completion offered something for {prefix}"
        );
    }
    let help = harness::confined(harness::safix())
        .arg("--help")
        .env_clear()
        .output()
        .expect("the binary cannot be run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&help.stdout),
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(
        !text.contains(grammar::CARD_SESSION),
        "help mentions the internal word\n{text}"
    );
}

/// Help that was asked for is the run's output: on standard output, alone,
/// with status 0, so `safix -h | less` pages it. A bare `safix` asked for
/// nothing and is refused, so its hint stays on standard error with status 1,
/// as does a word that names no subcommand.
#[test]
fn requested_help_is_on_standard_output_and_a_bare_run_is_not() {
    let run = |arguments: &[&str]| {
        harness::confined(harness::safix())
            .args(arguments)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .expect("the binary cannot be run")
    };
    let mut requested: Vec<Vec<&str>> = vec![
        vec!["-h"],
        vec!["--help"],
        vec!["help"],
        vec!["--profile", "work", "--help"],
        vec!["list", "alice", "-h"],
    ];
    for verb in grammar::ALL {
        requested.push(vec![verb.name, "-h"]);
        requested.push(vec![verb.name, "--help"]);
    }
    for arguments in &requested {
        let output = run(arguments);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            output.status.code(),
            Some(0),
            "`safix {}` exited {:?}",
            arguments.join(" "),
            output.status
        );
        assert!(
            stdout.starts_with("safix "),
            "`safix {}` printed no help on standard output:\n{stdout}",
            arguments.join(" ")
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "",
            "`safix {}` wrote to standard error",
            arguments.join(" ")
        );
    }

    let general = run(&["--help"]);
    for arguments in [&[][..], &["no-such-verb"][..]] {
        let output = run(arguments);
        assert_eq!(
            output.status.code(),
            Some(1),
            "`safix {}` exited {:?}",
            arguments.join(" "),
            output.status
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "",
            "`safix {}` wrote to standard output",
            arguments.join(" ")
        );
        assert!(
            !output.stderr.is_empty(),
            "`safix {}` said nothing",
            arguments.join(" ")
        );
    }
    let help = String::from_utf8_lossy(&general.stdout);
    let first = help.split_once("Example:").expect("missing example").0;
    for command in ["init", "fix", "set", "list", "run"] {
        assert!(first.contains(&format!("safix {command} ")), "{first}");
    }
    assert!(!first.contains("safix deploy"));
}

#[test]
fn bare_invocation_offers_one_step_without_evaluating_the_project() {
    let project = Project::new("hint").unwrap();
    let hint = |directory: &Path, expected: &str| {
        let output = harness::confined(harness::safix())
            .env_clear()
            .env("HOME", &project.directory)
            .env("SAFIX_NIX", project.directory.join("nix"))
            .current_dir(directory)
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&output.stderr);
        assert_eq!(message.lines().count(), 1, "{message}");
        assert!(message.contains(expected), "{message}");
    };
    hint(&project.directory, "git init");
    hint(&project.repository, "safix init");
    std::fs::write(project.repository.join("safix.toml"), "").unwrap();
    hint(&project.repository, "safix keygen --kind age");
    let keys = project.directory.join(".config/sops/age");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("keys.txt"), "location only").unwrap();
    hint(&project.repository.join("answers"), "safix list");
    assert_eq!(project.evaluations(), 0);
}

/// An evaluation that fails is an empty answer, never a refusal drawn over
/// the line.
#[test]
fn a_broken_declaration_completes_nothing_quietly() {
    let project = Project::new("broken").expect("the project cannot be made");
    script(
        &project.directory.join("nix"),
        "#!/bin/sh\necho 'error: undefined variable' >&2\nexit 1\n",
    )
    .expect("the stub cannot be written");
    let completed = project.complete(&["get", ""]);
    assert_eq!(completed.code, Some(0));
    assert_eq!(completed.stdout, "");
    assert_eq!(completed.stderr, "");
}

/// The entries offered are the named user's, or the default user's.
#[test]
fn entry_names_follow_the_user() {
    let project = Project::new("entries").expect("the project cannot be made");
    assert_eq!(
        project.complete(&["get", "alice", ""]).values(),
        ["api-token", "db-password"]
    );
    assert_eq!(project.complete(&["get", "bob", ""]).values(), ["other"]);
    assert_eq!(project.complete(&["get", "bob", "o"]).values(), ["other"]);
    assert_eq!(
        project.complete(&["get", ""]).values(),
        ["alice", "bob", "api-token", "db-password"]
    );
}

/// The mappings offered are the named target's.
#[test]
fn mapping_names_follow_the_target() {
    let project = Project::new("mappings").expect("the project cannot be made");
    project
        .answer(
            "bridge",
            r#"{"clanFlake":null,"mappings":[{"id":"clan-one"}]}"#,
        )
        .expect("the answer cannot be written");
    project
        .answer(
            "keepassxc",
            r#"{"mappings":[{"id":"kp-one"},{"id":"kp-two"}]}"#,
        )
        .expect("the answer cannot be written");
    project.commit().expect("the commit cannot be made");
    assert_eq!(
        project.complete(&["sync", "clan", ""]).values(),
        ["clan-one"]
    );
    assert_eq!(
        project.complete(&["audit", "keepassxc", ""]).values(),
        ["kp-one", "kp-two"]
    );
}

/// Every registered store target's mappings come out of the one attribute they
/// share, and each target is offered its own.
#[test]
fn mapping_names_of_every_registered_target_follow_their_word() {
    use safix_core::target_report::StoreTarget;

    let project = Project::new("stores").expect("the project cannot be made");
    let declared: serde_json::Map<String, serde_json::Value> = StoreTarget::ALL
        .iter()
        .map(|target| {
            let word = target.word();
            let mappings = serde_json::json!([{ "id": format!("in-{word}") }]);
            (
                word.to_owned(),
                serde_json::json!({ "settings": {}, "mappings": mappings }),
            )
        })
        .collect();
    project
        .answer("stores", &serde_json::json!(declared).to_string())
        .expect("the answer cannot be written");
    project.commit().expect("the commit cannot be made");
    for target in StoreTarget::ALL {
        let word = target.word();
        for verb in ["sync", "audit"] {
            assert_eq!(
                project.complete(&[verb, word, ""]).values(),
                [format!("in-{word}")],
                "{verb} {word}"
            );
        }
    }
}

/// Run with a terminal on standard input, as a shell runs it, the evaluation
/// still sees none.
#[test]
fn the_evaluation_cannot_read_the_terminal() {
    let project = Project::new("terminal").expect("the project cannot be made");
    let (_controller, device) = terminal().expect("no pseudo-terminal");
    let control = harness::confined("sh")
        .args(["-c", "[ -t 0 ]"])
        .stdin(device.try_clone().expect("the device cannot be shared"))
        .status()
        .expect("sh cannot be run");
    assert!(control.success(), "the device is not a terminal to a child");
    let completed = project.complete_with(&["get", "alice", ""], &[], Stdio::from(device));
    assert_eq!(completed.values(), ["api-token", "db-password"]);
    assert!(project.evaluations() > 0);
    assert!(
        !project.directory.join("terminal").exists(),
        "the evaluation was handed the terminal"
    );
}

/// A second Tab on an unchanged repository evaluates nothing.
#[test]
fn a_second_tab_evaluates_nothing() {
    let project = Project::new("second").expect("the project cannot be made");
    assert_eq!(
        project.complete(&["get", "alice", ""]).values(),
        ["api-token", "db-password"]
    );
    let first = project.evaluations();
    assert_eq!(first, 1);
    assert_eq!(project.complete(&["get", "bob", ""]).values(), ["other"]);
    assert_eq!(project.evaluations(), first, "the second Tab evaluated");
}

/// A change to a tracked file is seen on the very next Tab.
#[test]
fn an_edit_is_seen_on_the_next_tab() {
    let project = Project::new("edit").expect("the project cannot be made");
    assert_eq!(project.complete(&["get", "bob", ""]).values(), ["other"]);
    project
        .answer("placements", r#"{"bob":{"renamed":{}}}"#)
        .expect("the answer cannot be written");
    assert_eq!(project.complete(&["get", "bob", ""]).values(), ["renamed"]);
    assert_eq!(project.evaluations(), 2);
}

/// The cache is the operator's alone, and its name gives nothing away.
#[test]
fn the_cache_is_private() {
    use std::os::unix::fs::MetadataExt as _;
    let project = Project::new("private").expect("the project cannot be made");
    project.complete(&["get", "alice", ""]);
    let me = rustix::process::geteuid().as_raw();
    for directory in [project.cache().join("safix"), project.completion_cache()] {
        let metadata = std::fs::metadata(&directory).expect("no cache directory");
        assert_eq!(metadata.mode() & 0o777, 0o700, "{}", directory.display());
        assert_eq!(metadata.uid(), me);
    }
    let files: Vec<_> = std::fs::read_dir(project.completion_cache())
        .expect("the cache cannot be listed")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(files.len(), 1, "one file, no temporary left behind");
    for file in files {
        let metadata = file.metadata().expect("the file cannot be read");
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), me);
        let name = file.file_name().to_string_lossy().into_owned();
        assert!(
            name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit()),
            "{name}"
        );
    }
}

/// A cache home inside the repository is never written into.
#[test]
fn a_cache_inside_the_repository_is_never_written() {
    let project = Project::new("inside").expect("the project cannot be made");
    let inside = project.repository.join(".cache");
    let completed = project.complete_with(
        &["get", "alice", ""],
        &[("XDG_CACHE_HOME", inside.as_path())],
        Stdio::null(),
    );
    assert_eq!(completed.values(), ["api-token", "db-password"]);
    assert!(
        !inside.exists(),
        "a cache was written inside the repository"
    );
    let status = harness::confined("git")
        .args(["status", "--porcelain", "--untracked-files=all"])
        .current_dir(&project.repository)
        .output()
        .expect("git cannot be run");
    assert!(
        status.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&status.stdout)
    );
}

/// A cache file others could write is neither read nor rewritten.
#[test]
fn a_writable_cache_is_ignored() {
    use std::os::unix::fs::PermissionsExt as _;
    let project = Project::new("writable").expect("the project cannot be made");
    project.complete(&["get", "bob", ""]);
    let file = std::fs::read_dir(project.completion_cache())
        .expect("the cache cannot be listed")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .next()
        .expect("no cache file");
    let planted = std::fs::read_to_string(&file)
        .expect("the cache cannot be read")
        .replace("\"other\"", "\"planted\"");
    std::fs::write(&file, &planted).expect("the cache cannot be written");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666))
        .expect("the mode cannot be set");
    assert_eq!(project.complete(&["get", "bob", ""]).values(), ["other"]);
    assert_eq!(project.evaluations(), 2);
    assert_eq!(
        std::fs::read_to_string(&file).expect("the cache is gone"),
        planted
    );
}

/// `SAFIX_COMPLETION_CACHE=off` evaluates every time and writes nothing.
#[test]
fn the_cache_can_be_switched_off() {
    let project = Project::new("off").expect("the project cannot be made");
    for _ in 0..2 {
        let completed = project.complete_with(
            &["get", "alice", ""],
            &[("SAFIX_COMPLETION_CACHE", Path::new("off"))],
            Stdio::null(),
        );
        assert_eq!(completed.values(), ["api-token", "db-password"]);
    }
    assert_eq!(project.evaluations(), 2);
    assert!(!project.cache().exists());
}
