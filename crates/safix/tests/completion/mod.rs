//! What the completion suites share: a repository whose declarations a
//! counting nix stub answers from tracked JSON files, a way to run
//! `--candidates` in it, and a pseudo-terminal.

// A test's failure is the point, so the panicking constructions the workspace
// denies are what an assertion here is made of, as in `harness`. `dead_code`
// because each suite uses part of this module.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::missing_panics_doc
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Write an executable script.
pub fn script(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::write(path, text)?;
    let mut permissions = std::fs::metadata(path)?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(path, permissions)
}

/// What one `--candidates` run printed and how it ended.
pub struct Completed {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Completed {
    /// The candidates, without their descriptions and without directives.
    pub fn values(&self) -> Vec<&str> {
        self.stdout
            .lines()
            .filter(|line| !line.starts_with(':'))
            .map(|line| line.split('\t').next().unwrap_or_default())
            .collect()
    }
}

/// A repository with one commit, a nix stub that counts its runs and answers
/// each attribute from a JSON file tracked in the repository, and a cache home
/// of the suite's own.
pub struct Project {
    pub directory: PathBuf,
    pub repository: PathBuf,
}

impl Project {
    pub fn new(name: &str) -> std::io::Result<Self> {
        let directory =
            std::env::temp_dir().join(format!("safix-completions-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let repository = directory.join("repository");
        std::fs::create_dir_all(repository.join("answers"))?;
        let project = Self {
            directory,
            repository,
        };
        script(
            &project.directory.join("nix"),
            &format!(
                "#!/bin/sh\n\
                 echo run >> '{count}'\n\
                 if [ -t 0 ]; then echo tty >> '{terminal}'; fi\n\
                 for argument; do last=$argument; done\n\
                 answer='{answers}'/\"${{last##*.}}\".json\n\
                 if [ -f \"$answer\" ]; then cat \"$answer\"; else printf '{{}}'; fi\n",
                count = project.directory.join("evaluations").display(),
                terminal = project.directory.join("terminal").display(),
                answers = project.repository.join("answers").display(),
            ),
        )?;
        project.git(&["init", "-q"])?;
        project.answer(
            "placements",
            r#"{"alice":{"api-token":{},"db-password":{}},"bob":{"other":{}}}"#,
        )?;
        project.commit()?;
        Ok(project)
    }

    /// Write one attribute's answer into the working tree.
    pub fn answer(&self, attribute: &str, json: &str) -> std::io::Result<()> {
        std::fs::write(
            self.repository
                .join("answers")
                .join(format!("{attribute}.json")),
            json,
        )
    }

    /// Commit everything in the working tree.
    pub fn commit(&self) -> std::io::Result<()> {
        self.git(&["add", "-A"])?;
        self.git(&[
            "-c",
            "user.name=safix",
            "-c",
            "user.email=safix@example.invalid",
            "commit",
            "-qm",
            "answers",
        ])
    }

    pub fn git(&self, arguments: &[&str]) -> std::io::Result<()> {
        let status = Command::new("git")
            .args(arguments)
            .current_dir(&self.repository)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!("git {arguments:?} failed")))
        }
    }

    pub fn cache(&self) -> PathBuf {
        self.directory.join("cache")
    }

    /// The completion cache directory the runs below use.
    pub fn completion_cache(&self) -> PathBuf {
        self.cache().join("safix").join("completion")
    }

    /// How many times the nix stub has run.
    pub fn evaluations(&self) -> usize {
        std::fs::read_to_string(self.directory.join("evaluations"))
            .map(|text| text.lines().count())
            .unwrap_or_default()
    }

    /// Complete `safix <words>` from inside the repository.
    pub fn complete(&self, words: &[&str]) -> Completed {
        self.complete_with(words, &[], Stdio::null())
    }

    pub fn complete_with(
        &self,
        words: &[&str],
        environment: &[(&str, &Path)],
        stdin: Stdio,
    ) -> Completed {
        let mut command = Command::new(crate::harness::safix());
        command
            .args(["completions", "--candidates", "--", "safix"])
            .args(words)
            .current_dir(&self.repository)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.directory)
            .env("USER", "alice")
            .env("LOGNAME", "alice")
            .env("XDG_CACHE_HOME", self.cache())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SAFIX_NIX", self.directory.join("nix"))
            .stdin(stdin);
        for (variable, value) in environment {
            command.env(variable, value);
        }
        match command.output() {
            Ok(output) => Completed {
                code: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            },
            Err(cause) => Completed {
                code: None,
                stdout: String::new(),
                stderr: format!("could not spawn the command: {cause}"),
            },
        }
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// A pseudo-terminal: the controller, and the device a process can be given.
pub fn terminal() -> std::io::Result<(rustix::fd::OwnedFd, std::fs::File)> {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    grantpt(&controller)?;
    unlockpt(&controller)?;
    let name = ptsname(&controller, Vec::new())?;
    let path = name.to_str().map_err(std::io::Error::other)?;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    Ok((controller, device))
}

/// A program running on a pseudo-terminal of its own, as a person's shell
/// runs: a session leader whose controlling terminal it is, so a typed Ctrl-C
/// is a signal to its foreground process group.
pub struct Session {
    controller: std::fs::File,
    child: std::process::Child,
    seen: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl Project {
    /// The completion script for one shell, written beside the repository.
    pub fn script_for(&self, shell: &str) -> PathBuf {
        let output = Command::new(crate::harness::safix())
            .args(["completions", shell])
            .output()
            .expect("the binary cannot be run");
        assert!(output.status.success(), "completions {shell} failed");
        let path = self.directory.join(format!("completion.{shell}"));
        std::fs::write(&path, output.stdout).expect("the script cannot be written");
        path
    }

    /// A directory holding only `safix`, to put first on `PATH`.
    pub fn bin(&self) -> PathBuf {
        let bin = self.directory.join("bin");
        if !bin.exists() {
            std::fs::create_dir_all(&bin).expect("the directory cannot be made");
            std::os::unix::fs::symlink(crate::harness::safix(), bin.join("safix"))
                .expect("the link cannot be made");
        }
        bin
    }

    /// The environment every shell below runs under.
    pub fn shell_environment(&self, command: &mut Command) {
        let path = std::env::join_paths(
            std::iter::once(self.bin()).chain(
                std::env::var_os("PATH")
                    .iter()
                    .flat_map(std::env::split_paths),
            ),
        )
        .expect("the PATH cannot be joined");
        command
            .current_dir(&self.repository)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &self.directory)
            .env("USER", "alice")
            .env("LOGNAME", "alice")
            .env("TERM", "xterm")
            .env("XDG_CACHE_HOME", self.cache())
            .env("XDG_CONFIG_HOME", self.directory.join("config"))
            .env("XDG_DATA_HOME", self.directory.join("data"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SAFIX_NIX", self.directory.join("nix"))
            // NixOS's `/etc/zshenv`, which `zsh -f` still reads, resets
            // `PATH` unless this says the environment is already set up.
            .env("__NIXOS_SET_ENVIRONMENT_DONE", "1");
    }

    /// Run a shell non-interactively and collect what it printed.
    pub fn shell(&self, program: &str, arguments: &[&str]) -> Completed {
        let mut command = Command::new(program);
        command.args(arguments).stdin(Stdio::null());
        self.shell_environment(&mut command);
        let output = command.output().expect("the shell cannot be run");
        Completed {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Start an interactive shell on a pseudo-terminal of its own.
    pub fn session(&self, program: &str, arguments: &[&str]) -> Session {
        use rustix::fs::{Mode, OFlags, open};
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let controller =
            openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("no pseudo-terminal");
        grantpt(&controller).expect("the pseudo-terminal cannot be granted");
        unlockpt(&controller).expect("the pseudo-terminal cannot be unlocked");
        let name = ptsname(&controller, Vec::new()).expect("the pair has no name");
        let device = std::fs::File::from(
            open(
                name.as_c_str(),
                OFlags::RDWR | OFlags::NOCTTY,
                Mode::empty(),
            )
            .expect("the device cannot be opened"),
        );
        rustix::termios::tcsetwinsize(
            &device,
            rustix::termios::Winsize {
                ws_row: 40,
                ws_col: 200,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .expect("the size cannot be set");
        let mut command = Command::new("setsid");
        command
            .args(["-w", "-c", program])
            .args(arguments)
            .stdin(device.try_clone().expect("the device cannot be shared"))
            .stdout(device.try_clone().expect("the device cannot be shared"))
            .stderr(device);
        self.shell_environment(&mut command);
        let child = command.spawn().expect("the shell cannot be started");
        let controller = std::fs::File::from(controller);
        let reader = controller
            .try_clone()
            .expect("the controller cannot be shared");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read) = rustix::io::read(&reader, &mut buffer) {
                if read == 0 {
                    break;
                }
                into.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        });
        Session {
            controller,
            child,
            seen,
        }
    }
}

impl Session {
    /// Type these bytes.
    pub fn send(&mut self, typed: &str) {
        use std::io::Write as _;
        self.controller.write_all(typed.as_bytes()).unwrap();
        self.controller.flush().unwrap();
    }

    /// Everything the terminal has shown so far.
    pub fn shown(&self) -> String {
        String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
    }

    /// How much the terminal has shown so far, to look only past it later.
    pub fn mark(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// Wait until the terminal shows `text` after `from`, for at most `limit`.
    pub fn wait_for(&self, text: &str, from: usize, limit: std::time::Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < limit {
            let shown = self.seen.lock().unwrap();
            if String::from_utf8_lossy(shown.get(from..).unwrap_or_default()).contains(text) {
                return true;
            }
            drop(shown);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every file under `directory` named `name`.
pub fn found(directory: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path.clone());
            }
            if entry.file_name() == name {
                found.push(path);
            }
        }
    }
    found
}
