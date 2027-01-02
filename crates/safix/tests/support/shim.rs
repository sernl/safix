//! The four shims the residue and drill checks put in the runtime's way.
//!
//! Each is a deliberate perturbation, and each exists so an assertion is shown
//! to fail rather than assumed to be capable of failing. The role arrives in
//! `SAFIX_SHIM_ROLE` because three of the four stand in for a program the
//! runtime invokes with that program's own arguments, so there is no argument
//! left to carry it.
//!
//! - `spy` records the argument vector and environment it was handed and then
//!   becomes the real sops. It reads them from itself rather than from `/proc`,
//!   so the claim — that a plaintext value reached sops down neither channel —
//!   is made the same way on every platform. It also records the contents of the
//!   identity file it was pointed at, when it was pointed at one: an identity
//!   source built for one decrypt and swept afterwards cannot be read once the
//!   run is over, and what it held is the whole of the isolation claim.
//! - `interrupt` signals whoever invoked it and then does the real work, which
//!   turns "interrupted while sops holds the candidate document open" from a
//!   race into a fixture. It signals its parent alone rather than a process
//!   group, and it acts only before the sops subcommand `SAFIX_SHIM_HOLD`
//!   names, because a signal in front of every invocation would land in
//!   whichever window the run reached first rather than in the one being
//!   drilled.
//! - `hold` stands in for the sops invocation whose arguments carry the word
//!   `SAFIX_SHIM_HOLD`: it creates the file `SAFIX_SHIM_STARTED` names and then
//!   waits, so a test can signal the run while it is provably inside that call
//!   rather than hope to catch a sops that lives for milliseconds. A signal to
//!   the run's group ends it as it would end sops. Every other invocation, and
//!   this one if no signal comes within `HOLD_LIMIT`, is the real sops.
//! - `mutate` runs the real binary and then damages exactly one channel: a line
//!   on standard output, a line on standard error, a different exit status, a
//!   file left in the repository, a value left in the temporary directory, or a
//!   plaintext value written to a regular file in the repository. Each is a
//!   mutation some assertion is supposed to catch, and the drill fails unless
//!   the assertion that catches it is the one that exists to.

use std::io::Write as _;
use std::process::Command;

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == ["get"]
        && let Some(socket) = std::env::var_os("SAFIX_TEST_BAO_SOCKET")
    {
        let mut token = std::os::unix::net::UnixStream::connect(socket)
            .unwrap_or_else(|_| refuse("no token helper"));
        std::io::copy(&mut token, &mut std::io::stdout())
            .unwrap_or_else(|_| refuse("token pipe closed"));
        std::process::exit(0);
    }
    match environment("SAFIX_SHIM_ROLE").as_str() {
        "spy" => spy(&arguments),
        "store" => store(&arguments),
        "interrupt" => interrupt(&arguments),
        "mutate" => mutate(&arguments),
        "hold" => hold(&arguments),
        other => refuse(&format!("unknown shim role: {other}")),
    }
}

/// Record what sops was handed, then be sops.
fn spy(arguments: &[String]) -> ! {
    let spool = std::path::PathBuf::from(environment("SAFIX_SHIM_SPY"));
    if let Err(cause) = std::fs::create_dir_all(&spool) {
        refuse(&format!("could not open the spool: {cause}"));
    }

    let argv: Vec<String> = std::env::args().collect();
    append(&spool.join("argv"), &argv.join("\n"));

    let environ: Vec<String> = std::env::vars()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    append(&spool.join("environ"), &environ.join("\n"));

    if let Ok(named) = std::env::var("SOPS_AGE_KEY_FILE")
        && let Ok(identities) = std::fs::read_to_string(&named)
    {
        append(
            &spool.join("identity-files"),
            &format!("{named}\n{identities}"),
        );
    }

    become_sops(arguments)
}

/// Interrupt whoever invoked this, then be sops.
///
/// The signal is sent from inside the window drilled — the candidate document
/// is open because this is the sops invocation holding it — and the real work
/// follows at once and succeeds. Nothing is waited for in between: `kill`
/// returns once the signal is pending, and the run handles a pending signal
/// before its thread returns from waiting on this one, so a run that renamed
/// the candidate into place anyway would be one that read its own record of
/// the signal too late. This exits normally, which is what makes the run's own
/// status the thing under test: a runtime that reported its child's failure
/// would be answering a different question.
fn interrupt(arguments: &[String]) -> ! {
    let hold = environment("SAFIX_SHIM_HOLD");
    if arguments.first().is_some_and(|first| *first == hold) {
        signal_parent(std::os::unix::process::parent_id());
    }
    become_sops(arguments)
}

/// How long [`hold`] waits for a signal before it becomes sops: longer than the
/// harness waits for the window, so a test that never signals fails on the
/// harness's deadline and names the window, and short enough that a run
/// abandoned by its test does not linger.
const HOLD_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Announce the held invocation, wait to be signalled, then be sops.
///
/// The announcement is created exclusively, so a second invocation carrying
/// the held word refuses rather than announcing a window the test has already
/// acted on.
fn hold(arguments: &[String]) -> ! {
    let word = environment("SAFIX_SHIM_HOLD");
    if arguments.contains(&word) {
        let started = std::path::PathBuf::from(environment("SAFIX_SHIM_STARTED"));
        if let Err(cause) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&started)
        {
            refuse(&format!("could not create {}: {cause}", started.display()));
        }
        std::thread::sleep(HOLD_LIMIT);
    }
    become_sops(arguments)
}

/// `SIGINT` to the process that invoked this, and to nothing else.
///
/// The parent alone, rather than a process group: a group signal would reach
/// this process too, and a sops that died of the signal would make the run
/// report its child's failure instead of its own interruption, which is a
/// different claim.
///
/// `kill` is coreutils', which the suite already needs for `timeout` and `id`,
/// and `parent_id` is the standard library's — so no signal-sending dependency
/// is added to a crate whose shipped binary needs none.
fn signal_parent(parent: u32) {
    match Command::new("kill")
        .arg("-INT")
        .arg(parent.to_string())
        .status()
    {
        Ok(status) if status.success() => (),
        Ok(status) => refuse(&format!("kill -INT {parent} exited {status}")),
        Err(cause) => refuse(&format!("could not run kill: {cause}")),
    }
}

/// Run the real binary, then damage one channel.
fn mutate(arguments: &[String]) -> ! {
    let real = environment("SAFIX_SHIM_TARGET");
    let status = Command::new(&real).args(arguments).status();
    let code = match status {
        Ok(status) => status.code().unwrap_or(128),
        Err(cause) => refuse(&format!("could not run '{real}': {cause}")),
    };

    match environment("SAFIX_SHIM_MUTATION").as_str() {
        "stdout" => println!("a line the runtime does not print"),
        "stderr" => eprintln!("a note the runtime does not write"),
        "status" => std::process::exit(3),
        "effects" => {
            let repository = std::path::PathBuf::from(environment("SAFIX_REPO_ROOT"));
            write(&repository.join("an-extra-file"), "");
        }
        "residue" => {
            let temporary = std::path::PathBuf::from(environment("TMPDIR"));
            write(&temporary.join("leaked"), &environment("SAFIX_SHIM_VALUE"));
        }
        // Neither in the temporary directory nor named like a candidate
        // document, so the residue sweep and the scratch sweep both pass over
        // it and only a trace of the write itself can catch it.
        "plaintext" => {
            let repository = std::path::PathBuf::from(environment("SAFIX_REPO_ROOT"));
            write(
                &repository.join("a-plaintext-note"),
                &environment("SAFIX_SHIM_VALUE"),
            );
        }
        other => refuse(&format!("unknown mutation: {other}")),
    }
    std::process::exit(code)
}

/// Hand the arguments to the sops the fixture actually has.
fn become_sops(arguments: &[String]) -> ! {
    let real = environment("SAFIX_SHIM_SOPS");
    match Command::new(&real).args(arguments).status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(128)),
        Err(cause) => refuse(&format!("could not run '{real}': {cause}")),
    }
}

/// One environment variable the caller is required to have set.
fn environment(variable: &str) -> String {
    match std::env::var(variable) {
        Ok(value) => value,
        Err(_) => refuse(&format!("{variable} is unset")),
    }
}

/// Append a record to a spool file.
fn append(path: &std::path::Path, text: &str) {
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path);
    match opened {
        Ok(mut file) => {
            if writeln!(file, "{text}").is_err() {
                refuse("could not write the spool");
            }
        }
        Err(cause) => refuse(&format!("could not open {}: {cause}", path.display())),
    }
}

/// Write a file the drill's assertion is expected to find.
fn write(path: &std::path::Path, text: &str) {
    if let Err(cause) = std::fs::write(path, text) {
        refuse(&format!("could not write {}: {cause}", path.display()));
    }
}

/// Refuse loudly: a shim that failed quietly would make a drill pass by not
/// running.
fn refuse(reason: &str) -> ! {
    eprintln!("shim: {reason}");
    std::process::exit(127)
}

// Exercise the real client at every boundary except the fault being injected.
fn store(arguments: &[String]) -> ! {
    use std::os::unix::process::CommandExt as _;
    let real = environment("SAFIX_SHIM_TARGET");
    let mark = std::path::PathBuf::from(environment("SAFIX_SHIM_STARTED"));
    let leaks = |word: &str| word.contains("matrix-canary-");
    if arguments.iter().any(|arg| leaks(arg)) || std::env::vars().any(|(_, value)| leaks(&value)) {
        write(&mark.with_extension("leak"), "leak");
        refuse("value in argv or environment");
    }
    let mut command = Command::new(real);
    command.args(arguments);
    let verb = environment("SAFIX_SHIM_HOLD");
    if environment("SAFIX_SHIM_FAULT") == "race" && !mark.with_extension("read").exists() {
        let operation = match verb.as_str() {
            "insert" | "edit" => "show",
            "patch" => "get",
            "set" => "decrypt",
            "--encrypt" => "--decrypt",
            "store" => "lookup",
            _ => refuse("unknown client"),
        };
        if arguments.iter().any(|word| word == operation) {
            let code = command.status().unwrap_or_else(|_| refuse("no client"));
            if code.success() {
                // A Secret Service read needs two matching lookup replies.
                if verb == "store" && !mark.with_extension("first").exists() {
                    write(&mark.with_extension("first"), "read");
                    std::process::exit(0);
                }
                write(&mark.with_extension("read"), "ready");
                let start = std::time::Instant::now();
                while !mark.with_extension("continue").exists() {
                    if start.elapsed().as_secs() >= 30 {
                        refuse("timed out after reading");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            std::process::exit(code.code().unwrap_or(75));
        }
    }
    if arguments.contains(&verb)
        || (verb == "edit"
            && arguments
                .iter()
                .any(|word| matches!(word.as_str(), "create" | "add")))
    {
        write(&mark, "reached");
        match environment("SAFIX_SHIM_FAULT").as_str() {
            "before" => std::process::exit(75),
            "readonly" => refuse("Read-only file system"),
            "full" => refuse("No space left on device"),
            "during" => {
                let mut child = command.spawn().unwrap_or_else(|_| refuse("no client"));
                let _ = child.kill();
                let _ = child.wait();
                std::process::exit(75);
            }
            "silent" => {
                if !command.status().is_ok_and(|s| s.success()) {
                    refuse("client refused before silent reply");
                }
                // The interactive KeePassXC client has a two-minute limit.
                let _ = Command::new("sleep").arg("150").status();
                refuse("reply was not bounded");
            }
            "after" => {
                if command.status().is_ok_and(|s| s.success()) {
                    write(&mark, "accepted");
                }
                std::process::exit(75);
            }
            "lost" => std::process::exit(0),
            _ => (),
        }
    }
    let _ = command.exec();
    refuse("could not start client")
}
