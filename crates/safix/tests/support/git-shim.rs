//! The git the commit-ordering drills point safix at, to refuse one commit.
//!
//! `SAFIX_SHIM_GIT` names the real git; `SAFIX_GIT_SHIM_REFUSE_ROOT` names one
//! repository's working tree whose `commit` invocation this refuses. Every
//! other invocation — `add`, `status`, `rev-parse`, `var`, and `commit` at any
//! other root — passes straight through to the real git, so the preflight and
//! the vault-root commit a half-landed-state drill depends on are unaffected.
//!
//! Canonicalized before comparison, because `-C` is handed whatever path the
//! runtime resolved a root to, which need not be spelled identically to the
//! path the drill named when it set the variable.

use std::path::PathBuf;
use std::process::Command;

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let real = std::env::var("SAFIX_SHIM_GIT").unwrap_or_else(|_| "git".to_owned());

    if refuses(&arguments) {
        eprintln!("safix-git-shim: refusing this commit for the drill");
        std::process::exit(1);
    }

    let saving = arguments.iter().any(|s| s == "core.fsync=all");
    let adding = saving && arguments.iter().any(|s| s == "add");
    if adding {
        if let Some(dir) = std::env::var_os("SAFIX_GIT_SHIM_FULL") {
            full_disk(&real, &arguments, std::path::Path::new(&dir));
        }
        checkpoint();
    }
    let status = Command::new(real)
        .args(&arguments)
        .status()
        .unwrap_or_else(|cause| {
            eprintln!("safix-git-shim: could not run the real git: {cause}");
            std::process::exit(1);
        });
    if status.success()
        && saving
        && arguments
            .iter()
            .any(|s| matches!(s.as_str(), "add" | "commit" | "reset"))
    {
        checkpoint();
    }
    std::process::exit(status.code().unwrap_or(1));
}

/// Whether this invocation is a `commit` at the root the drill named.
fn refuses(arguments: &[String]) -> bool {
    let Ok(refuse_root) = std::env::var("SAFIX_GIT_SHIM_REFUSE_ROOT") else {
        return false;
    };
    if !arguments.iter().any(|argument| argument == "commit") {
        return false;
    }
    let Some(named) = named_root(arguments) else {
        return false;
    };
    canonicalized(&named) == canonicalized(&PathBuf::from(refuse_root))
}

/// The path following this invocation's `-C`, if it named one.
fn named_root(arguments: &[String]) -> Option<PathBuf> {
    let position = arguments.iter().position(|argument| argument == "-C")?;
    arguments.get(position.checked_add(1)?).map(PathBuf::from)
}

fn canonicalized(path: &std::path::Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

// A real Git operation has returned, but safix is still waiting for the shim.
fn checkpoint() {
    use std::io::{Read, Write};
    let Ok(endpoint) = std::env::var("SAFIX_GIT_SHIM_BARRIER") else {
        return;
    };
    let Ok(mut stream) = std::net::TcpStream::connect(endpoint) else {
        std::process::exit(1)
    };
    let _ = stream.write_all(b"POST /checkpoint HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    // A closed connection means the parent died before releasing the barrier.
    let mut response = Vec::new();
    if stream.read_to_end(&mut response).is_err() || !response.starts_with(b"HTTP/1.1 200 ") {
        std::process::exit(1);
    }
}

// Restrict only this git add's new objects to a one-page tmpfs. No mount
// persists in the host namespace and none of the host's free space is used.
fn full_disk(real: &str, arguments: &[String], directory: &std::path::Path) -> ! {
    let Some(root) = named_root(arguments) else {
        std::process::exit(1)
    };
    let result = Command::new("bwrap")
        .args([
            "--unshare-user",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--bind",
        ])
        .arg(&root)
        .arg(&root)
        .args(["--size", "4096", "--tmpfs"])
        .arg(directory)
        .args(["--setenv", "GIT_OBJECT_DIRECTORY"])
        .arg(directory)
        .args(["--setenv", "GIT_ALTERNATE_OBJECT_DIRECTORIES"])
        .arg(root.join(".git/objects"))
        .args([
            "bash",
            "-c",
            r#"
            dd if=/dev/zero of="$GIT_OBJECT_DIRECTORY/fill" bs=4096 count=2 || exec "$@"
            exit 0
        "#,
            "bash",
        ])
        .arg(real)
        .args(arguments)
        .env("LC_ALL", "C")
        .output();
    if let Ok(output) = result
        && !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("No space left on device")
    {
        let _ = std::fs::write(directory.join("enospc"), []);
    }
    std::process::exit(1)
}
