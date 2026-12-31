//! The four completion scripts, run by the shells they are written for.
//!
//! A separate target from `completions` because each test here needs a shell
//! the rest of the suite has no use for; the check that runs it adds bash, zsh,
//! fish and nushell and nothing else.
//!
//! Those checks set `SAFIX_TEST_REQUIRE_SHELLS`, so a shell missing there fails.
//! Anywhere else, the whole-suite run included, a test whose shell is absent
//! says so and asserts nothing, so that run stays honest about what it did not
//! check without carrying four shells it has no other use for.

mod completion;
mod harness;

use std::time::Duration;

use completion::{Project, found};

/// How long a shell may take to draw the prompt its setup line sets.
///
/// An upper bound and not an expectation: the wait ends at the prompt. A
/// zsh running `compinit` on a machine many builds are sharing has been
/// observed taking more than twenty seconds to get there, and a shorter
/// bound fails that run without saying anything about completion.
const SHELL_START: Duration = Duration::from_secs(180);

/// The entries alice holds, as each shell's answer is compared with.
const ALICE: [&str; 2] = ["api-token", "db-password"];

/// Whether a program is on `PATH`.
fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join(program).is_file())
    })
}

/// Whether every program a test drives is here: each on `PATH`, and the bash
/// the interactive one, whose `complete` builtin the script registers with.
/// Absent, a program fails the run when `SAFIX_TEST_REQUIRE_SHELLS` says it
/// must be there, and is reported and skipped otherwise.
fn available(programs: &[&str]) -> bool {
    use std::io::Write as _;

    let missing: Vec<&str> = programs
        .iter()
        .copied()
        .filter(|program| {
            if !on_path(program) {
                return true;
            }
            *program == "bash"
                && !harness::confined("bash")
                    .args(["-c", "type -t complete"])
                    .output()
                    .is_ok_and(|output| output.stdout.starts_with(b"builtin"))
        })
        .collect();
    if missing.is_empty() {
        return true;
    }
    assert!(
        std::env::var_os("SAFIX_TEST_REQUIRE_SHELLS").is_none(),
        "{missing:?} not on PATH (or a bash without `complete`), and this run requires them"
    );
    writeln!(
        std::io::stderr(),
        "skipped {}: {missing:?} missing from PATH or non-interactive bash without `complete`",
        std::thread::current().name().unwrap_or("shell test")
    )
    .expect("cannot report a skipped shell test");
    false
}

/// The mapping names the hostile drill declares: shell syntax of every kind,
/// a newline, and one ordinary name.
const HOSTILE: &str = r#"{"clanFlake":null,"mappings":[
  {"id":"$(touch pwned)"},{"id":"`touch pwned`"},{"id":"a;touch pwned"},
  {"id":"*"},{"id":"line\nbreak"},{"id":"good-one"}]}"#;

/// What bash's completion function leaves in `COMPREPLY` for `line`.
fn bash(project: &Project, line: &str, words: &str, cword: usize) -> Vec<String> {
    let script = project.script_for("bash");
    let program = format!(
        "source '{}' && COMP_LINE='{line}' && COMP_POINT=${{#COMP_LINE}} && \
         COMP_WORDS=({words}) && COMP_CWORD={cword} && _safix && \
         printf '%s\\n' \"${{COMPREPLY[@]}}\"",
        script.display()
    );
    let ran = project.shell("bash", &["--norc", "--noprofile", "-c", &program]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    ran.stdout.lines().map(str::to_owned).collect()
}

/// What zsh's completion function hands `compadd` for `words`, with the
/// completion system's own functions replaced by ones that print.
fn zsh(project: &Project, words: &str, current: usize) -> Vec<String> {
    let script = project.script_for("zsh");
    let program = format!(
        "compdef() {{ :; }}; \
         compadd() {{ while [[ $1 != -- ]]; do shift; done; shift; print -rl -- \"$@\"; }}; \
         _describe() {{ :; }}; _files() {{ print -r -- ':files'; }}; \
         source '{}'; words=({words}); CURRENT={current}; _safix",
        script.display()
    );
    let ran = project.shell("zsh", &["-f", "-c", &program]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    ran.stdout.lines().map(str::to_owned).collect()
}

/// What fish's `complete -C` offers for `line`.
fn fish(project: &Project, line: &str) -> Vec<String> {
    let script = project.script_for("fish");
    let program = format!("source '{}'; complete -C '{line}'", script.display());
    let ran = project.shell("fish", &["--no-config", "-c", &program]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    ran.values().into_iter().map(str::to_owned).collect()
}

/// What nushell's completer returns for `spans`.
fn nushell(project: &Project, spans: &str) -> Vec<String> {
    let script = project.script_for("nushell");
    let program = format!(
        "source '{}'; nu-complete safix {spans} | get value | each {{|value| print $value }} | ignore",
        script.display()
    );
    let ran = project.shell("nu", &["--no-config-file", "-c", &program]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    ran.stdout.lines().map(str::to_owned).collect()
}

#[test]
fn bash_completes_entry_names() {
    if !available(&["bash"]) {
        return;
    }
    let project = Project::new("bash").expect("the project cannot be made");
    assert_eq!(
        bash(&project, "safix get alice ", r#"safix get alice """#, 3),
        ALICE
    );
    assert_eq!(
        bash(
            &project,
            "safix install x --check-mode=d",
            "safix install x --check-mode = d",
            5
        ),
        ["document"]
    );
    assert_eq!(
        bash(&project, "safix run --ask", "safix run --ask", 2),
        ["--ask-missing"]
    );
}

fn literal_file_candidates(shell: &str, fixture: &str) {
    let project = Project::new(fixture).expect("the project cannot be made");
    let names = [
        "input $(touch pwned)",
        "input 'quoted'",
        "input $USER",
        "input `touch pwned`",
        "input two words",
    ];
    for name in names {
        std::fs::write(project.repository.join(name), "").expect("cannot create a candidate");
    }
    let script = project.script_for("bash");
    let program = r#"
        source "$1" || exit 1
        COMP_LINE="safix install input"
        COMP_POINT=${#COMP_LINE}
        COMP_WORDS=(safix install input)
        COMP_CWORD=2
        _safix || exit 2
        printf '%s\n' "${COMPREPLY[@]}"
    "#;
    let ran = project.shell(
        shell,
        &[
            "--norc",
            "--noprofile",
            "-c",
            program,
            "completion",
            script.to_str().expect("the script path is UTF-8"),
        ],
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let mut offered: Vec<_> = ran.stdout.lines().collect();
    offered.sort_unstable();
    let mut expected = names;
    expected.sort_unstable();
    assert_eq!(offered, expected, "{}", ran.stderr);
    assert!(found(&project.directory, "pwned").is_empty());
}

#[test]
fn bash_keeps_file_candidates_literal_without_bash_completion() {
    if available(&["bash"]) {
        literal_file_candidates("bash", "literal-files");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn bash_on_macos_keeps_file_candidates_literal() {
    literal_file_candidates("/bin/bash", "literal-files-system");
}

#[test]
fn zsh_completes_entry_names() {
    if !available(&["zsh"]) {
        return;
    }
    let project = Project::new("zsh").expect("the project cannot be made");
    assert_eq!(zsh(&project, r#"safix get alice """#, 4), ALICE);
    assert_eq!(zsh(&project, r#"safix install """#, 3), [":files"]);
    assert_eq!(zsh(&project, "safix run --ask", 3), ["--ask-missing"]);
}

#[test]
fn fish_completes_entry_names() {
    if !available(&["fish"]) {
        return;
    }
    let project = Project::new("fish").expect("the project cannot be made");
    assert_eq!(fish(&project, "safix get alice "), ALICE);
    assert_eq!(fish(&project, "safix run --ask"), ["--ask-missing"]);
}

#[test]
fn nushell_completes_entry_names() {
    if !available(&["nu"]) {
        return;
    }
    let project = Project::new("nushell").expect("the project cannot be made");
    assert_eq!(nushell(&project, r#"[safix get alice ""]"#), ALICE);
    assert_eq!(nushell(&project, "[safix run --ask]"), ["--ask-missing"]);
}

/// Through the real completion system: compinit, a Tab on a terminal, and
/// the line zsh leaves behind.
#[test]
fn zsh_inserts_through_compsys() {
    if !available(&["zsh", "setsid"]) {
        return;
    }
    let project = Project::new("compsys").expect("the project cannot be made");
    project
        .answer(
            "bridge",
            r#"{"clanFlake":null,"mappings":[{"id":"only-mapping"}]}"#,
        )
        .expect("the answer cannot be written");
    project.commit().expect("the commit cannot be made");
    let script = project.script_for("zsh");
    let functions = project.directory.join("functions");
    std::fs::create_dir_all(&functions).expect("the directory cannot be made");
    std::fs::copy(&script, functions.join("_safix")).expect("the script cannot be copied");

    let mut session = project.session("zsh", &["-f", "-i"]);
    // The marker is spelled in halves so that the echo of this line cannot
    // be mistaken for the prompt it sets: a Tab typed while zsh is still
    // starting reaches no completion system.
    session.send(&format!(
        "PS1='READ''Y> '; fpath=('{}' $fpath); autoload -Uz compinit; compinit -u -D\n",
        functions.display()
    ));
    assert!(
        session.wait_for("READY> ", 0, SHELL_START),
        "zsh never prompted:\n{}",
        session.shown()
    );
    let mark = session.mark();
    session.send("safix sync clan o\t");
    assert!(
        session.wait_for("only-mapping", mark, Duration::from_secs(20)),
        "zsh inserted nothing:\n{}",
        session.shown()
    );
    let mark = session.mark();
    session.send("\x01print -r -- \x05\n");
    assert!(
        session.wait_for(
            "\nsafix sync clan only-mapping\r",
            mark,
            Duration::from_secs(20)
        ),
        "the line zsh left is not the completed one:\n{}",
        session.shown()
    );
}

/// No shell is offered a name that is shell syntax, or made to run it.
#[test]
fn a_hostile_mapping_name_is_not_offered_in_any_shell() {
    if !available(&["bash", "zsh", "fish", "nu"]) {
        return;
    }
    let project = Project::new("hostile").expect("the project cannot be made");
    project
        .answer("bridge", HOSTILE)
        .expect("the answer cannot be written");
    project.commit().expect("the commit cannot be made");
    std::fs::write(project.repository.join("decoy"), "").expect("the decoy cannot be written");

    let offered = [
        (
            "bash",
            bash(&project, "safix sync clan ", r#"safix sync clan """#, 3),
        ),
        ("zsh", zsh(&project, r#"safix sync clan """#, 4)),
        ("fish", fish(&project, "safix sync clan ")),
        ("nushell", nushell(&project, r#"[safix sync clan ""]"#)),
    ];
    let wrong: Vec<_> = offered
        .iter()
        .filter(|(_, names)| names.as_slice() != ["good-one"])
        .collect();
    assert_eq!(
        wrong,
        Vec::<&(&str, Vec<String>)>::new(),
        "shells offering more than good-one"
    );
    assert_eq!(
        found(&project.directory, "pwned"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// A cache file with the right key and modes still cannot put a hostile name
/// on the line: names are held to the alphabet when read back as well.
#[test]
fn bash_rejects_a_planted_cache() {
    if !available(&["bash"]) {
        return;
    }
    let project = Project::new("planted").expect("the project cannot be made");
    project
        .answer(
            "bridge",
            r#"{"clanFlake":null,"mappings":[{"id":"good-one"}]}"#,
        )
        .expect("the answer cannot be written");
    project.commit().expect("the commit cannot be made");
    assert_eq!(
        bash(&project, "safix sync clan ", r#"safix sync clan """#, 3),
        ["good-one"]
    );
    let file = std::fs::read_dir(project.completion_cache())
        .expect("the cache cannot be listed")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .next()
        .expect("no cache file");
    let planted = std::fs::read_to_string(&file)
        .expect("the cache cannot be read")
        .replace("\"good-one\"", "\"good-one\",\"$(touch pwned)\"");
    std::fs::write(&file, planted).expect("the cache cannot be written");
    let evaluations = project.evaluations();
    assert_eq!(
        bash(&project, "safix sync clan ", r#"safix sync clan """#, 3),
        ["good-one"]
    );
    assert_eq!(
        project.evaluations(),
        evaluations,
        "the planted cache was not read"
    );
    assert_eq!(
        found(&project.directory, "pwned"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// Whether a process is still running.
fn alive(pid: i32) -> bool {
    rustix::process::Pid::from_raw(pid)
        .is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
}

/// The pid the slow stub wrote, once it has written one.
fn stub_pid(project: &Project) -> Option<i32> {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        if let Some(pid) = std::fs::read_to_string(project.directory.join("stub.pid"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
        {
            return Some(pid);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Ctrl-C during a slow evaluation gives the prompt back and leaves no
/// evaluation behind, in bash and in zsh; fish's `complete -C` ends on an
/// interrupt too.
#[test]
fn an_interrupt_abandons_a_slow_completion() {
    if !available(&["bash", "zsh", "fish", "setsid"]) {
        return;
    }
    // Each marker is spelled in halves, as in `zsh_inserts_through_compsys`.
    for (shell, setup) in [
        ("bash", "PS1='READ''Y> '; source '{script}'\n"),
        (
            "zsh",
            "PS1='READ''Y> '; fpath=('{functions}' $fpath); autoload -Uz compinit; compinit -u -D\n",
        ),
    ] {
        let project =
            Project::new(&format!("interrupt-{shell}")).expect("the project cannot be made");
        completion::script(
            &project.directory.join("nix"),
            &format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 300\n",
                project.directory.join("stub.pid").display()
            ),
        )
        .expect("the stub cannot be written");
        let script = project.script_for(shell);
        let functions = project.directory.join("functions");
        std::fs::create_dir_all(&functions).expect("the directory cannot be made");
        std::fs::copy(&script, functions.join("_safix")).expect("the script cannot be copied");

        let arguments: &[&str] = if shell == "bash" {
            &["--norc", "--noprofile", "-i"]
        } else {
            &["-f", "-i"]
        };
        let mut session = project.session(shell, arguments);
        session.send(
            &setup
                .replace("{script}", &script.display().to_string())
                .replace("{functions}", &functions.display().to_string()),
        );
        assert!(
            session.wait_for("READY> ", 0, SHELL_START),
            "{shell} never prompted:\n{}",
            session.shown()
        );
        let mark = session.mark();
        session.send("safix get alice \t");
        let pid = stub_pid(&project).unwrap_or_default();
        assert_ne!(pid, 0, "{shell}: the evaluation never started");
        let mark = session.mark().max(mark);
        session.send("\x03");
        // The interrupt has taken effect once the evaluation is gone: the
        // terminal sends it to the foreground group, which the evaluation is
        // in. How long a loaded machine takes to get there is setup, so it is
        // given the same generous wait the evaluation was given to start.
        let start = std::time::Instant::now();
        while alive(pid) && start.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !alive(pid),
            "{shell}: the evaluation outlived the interrupt"
        );
        // The promise under test: from there, the line is the operator's again
        // within two seconds. Bash draws a new prompt and zsh returns to the
        // same line; either way the next thing typed runs. Two seconds is
        // generous for a prompt redraw and one `echo`, which is all the shell
        // has left to do once its evaluation is gone; a shell that went on
        // waiting for the evaluation's output would take the whole of it.
        session.send("\x15echo $((40+2))\n");
        assert!(
            session.wait_for("42\r\n", mark, Duration::from_secs(2)),
            "{shell}: the line was not given back within two seconds of the evaluation ending:\n{}",
            session.shown()
        );
    }

    // The interrupt is sent once the evaluation is seen running, to fish's whole
    // process group the way a terminal sends Ctrl-C, so it cannot land before
    // there is anything to abandon.
    let project = Project::new("interrupt-fish").expect("the project cannot be made");
    completion::script(
        &project.directory.join("nix"),
        &format!(
            "#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n",
            project.directory.join("stub.pid").display()
        ),
    )
    .expect("the stub cannot be written");
    let script = project.script_for("fish");
    let program = format!(
        "source '{}'; complete -C 'safix get alice '",
        script.display()
    );
    let mut command = harness::confined("fish");
    command
        .args(["--no-config", "-c", &program])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    project.shell_environment(&mut command);
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut fish = command.spawn().expect("fish cannot be run");
    let evaluating = stub_pid(&project).unwrap_or_default();
    assert_ne!(evaluating, 0, "fish: the evaluation never started");
    let interrupted = std::time::Instant::now();
    let group = rustix::process::Pid::from_raw(i32::try_from(fish.id()).expect("a pid fits"))
        .expect("fish has a pid");
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::INT);
    let _ = fish.wait();
    assert!(
        interrupted.elapsed() < Duration::from_secs(8),
        "fish's complete -C outlived an interrupt by {:?}",
        interrupted.elapsed()
    );
}

/// nushell reads the keyboard itself while a completer runs, so Ctrl-C reaches
/// no process and the evaluation runs on; observed with nushell 0.116.1, the
/// line stayed held for the whole of a thirty-second evaluation. The script
/// bounds it instead, at ten seconds unless `SAFIX_COMPLETION_DEADLINE` says
/// otherwise: the evaluation is killed and the line is the operator's again.
///
/// Drill, observed: with the script's `with-env` removed, the evaluation
/// outlives the deadline and the test fails saying so.
#[test]
fn nushell_bounds_a_slow_completion() {
    if !available(&["nu", "setsid"]) {
        return;
    }
    let project = Project::new("interrupt-nushell").expect("the project cannot be made");
    completion::script(
        &project.directory.join("nix"),
        &format!(
            "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
            project.directory.join("stub.pid").display()
        ),
    )
    .expect("the stub cannot be written");
    // Where `$nu.user-autoload-dirs | first` points under this environment's
    // XDG_CONFIG_HOME, which is where the documented command saves it.
    let autoload = project.directory.join("config/nushell/autoload");
    std::fs::create_dir_all(&autoload).expect("the directory cannot be made");
    std::fs::copy(project.script_for("nushell"), autoload.join("safix.nu"))
        .expect("the script cannot be copied");

    let mut session = project.session("nu", &[]);
    // The marker is spelled in halves so that the echo of this line cannot
    // be mistaken for the prompt it sets.
    session.send("$env.PROMPT_COMMAND = {|| 'RE' + 'ADY' }; $env.PROMPT_COMMAND_RIGHT = ''\r");
    assert!(
        session.wait_for("READY", 0, SHELL_START),
        "nu never prompted:\n{}",
        session.shown()
    );
    let mark = session.mark();
    session.send("safix get alice \t");
    let pid = stub_pid(&project).unwrap_or_default();
    assert_ne!(pid, 0, "nu: the evaluation never started");
    let started = std::time::Instant::now();
    session.send("\x03");
    // The deadline is ten seconds; the wait beyond it is for a loaded machine,
    // and a script that set no deadline would leave the evaluation its whole
    // minute.
    while alive(pid) && started.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !alive(pid),
        "nu: the evaluation outlived its ten-second deadline"
    );
    // As for the other shells: once the evaluation is gone, the next line
    // typed runs within two seconds.
    let mark = session.mark().max(mark);
    session.send("\x15print ('line-' + 'back')\r");
    assert!(
        session.wait_for("line-back", mark, Duration::from_secs(2)),
        "nu: the line was not given back within two seconds of the evaluation ending:\n{}",
        session.shown()
    );
}
