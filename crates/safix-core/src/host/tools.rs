//! A machine job must not inherit an operator's executable search path or tool overrides.

use std::collections::BTreeMap;
use std::env;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Action, Result, UserStore, fail, io};

#[cfg(target_os = "linux")]
pub(super) const PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
#[cfg(target_os = "macos")]
pub(super) const PATH: &str = "/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const PROGRAMS: &[&str] = &[
    "age",
    "age-keygen",
    "sops",
    "ssh-to-age",
    "gpg",
    "ssh-keygen",
    "systemctl",
    "launchctl",
    "rc-update",
    "rc-service",
    "mount",
    "umount",
    "restorecon",
    "update-grub",
    "dracut",
    "mkinitramfs",
    "update-initramfs",
    "lsinitrd",
    "lsinitramfs",
    "git",
];

pub(super) type Programs = BTreeMap<String, PathBuf>;

fn unsafe_path(path: &Path, name: &str) -> super::Error {
    let dir = PATH.split(':').next().unwrap_or_default();
    fail(format!(
        "{} is not a root-controlled path for {name}; verify a standalone copy first, then run sudo install -d -o root -m 755 {dir} && sudo install -o root -m 755 {name} {dir}/",
        path.display()
    ))
}

// Check each directory before following a link in it. Canonicalization alone loses the
// replaceable prefix, including intermediate links in a chain of otherwise safe targets.
pub(super) fn resolve(path: &Path, name: &str, depth: u8) -> Result<PathBuf> {
    if !path.is_absolute() || depth > 40 {
        return Err(unsafe_path(path, name));
    }
    let mut at = PathBuf::new();
    for part in path.components() {
        at.push(part);
        let meta = at.symlink_metadata().map_err(io(&at))?;
        // A multi-user Nix store is sticky and writable by build users.
        // All children we traverse must themselves be root-owned.
        let store =
            at == Path::new("/nix/store") && meta.is_dir() && meta.mode() & 0o1002 == 0o1000;
        if meta.uid() != 0 || (!store && !meta.is_symlink() && meta.mode() & 0o022 != 0) {
            return Err(unsafe_path(&at, name));
        }
        if meta.is_symlink() {
            let link = at.read_link().map_err(io(&at))?;
            at.pop();
            at = resolve(&at.join(link), name, depth.saturating_add(1))?;
        }
    }
    at.canonicalize().map_err(io(&at))
}

pub(super) fn trusted(path: &Path, name: &str) -> Result<PathBuf> {
    let path = resolve(path, name, 0)?;
    let meta = path.metadata().map_err(io(&path))?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(unsafe_path(&path, name));
    }
    Ok(path)
}

pub(super) fn lookup(name: &str) -> Result<Option<PathBuf>> {
    let Some(search) = env::var_os("PATH") else {
        return Ok(None);
    };
    for dir in env::split_paths(&search) {
        let path = dir.join(name);
        if path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
        {
            trusted(&path, name)?;
            return Ok(Some(path));
        }
    }
    Ok(None)
}

pub(super) fn capture(user: bool) -> Result<Programs> {
    let mut programs = Programs::new();
    if !user {
        for directory in env::split_paths(PATH) {
            if directory.try_exists().map_err(io(&directory))? {
                resolve(&directory, "safix", 0)?;
            }
        }
        let exe = env::current_exe().map_err(io(Path::new("safix")))?;
        programs.insert("safix".into(), trusted(&exe, "safix")?);
        for &name in PROGRAMS {
            if let Some(path) = lookup(name)? {
                programs.insert(name.into(), path);
            }
        }
    }
    Ok(programs)
}

pub(super) fn verify(record: &Programs, user: bool) -> Result<()> {
    let now = capture(user)?;
    for name in record.keys().chain(now.keys()) {
        if record.get(name) != now.get(name) {
            return Err(fail(format!(
                "the path of {name} differs from setup; restore it before continuing"
            )));
        }
    }
    Ok(())
}

/// Re-execute the machine CLI with a closed environment before it dispatches subprocesses.
///
/// # Errors
/// Refuses untrusted executable paths or failure to replace the process.
pub fn secure_cli(user: bool, action: &Action) -> Result<()> {
    if user || !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let exe = env::current_exe().map_err(io(Path::new("safix")))?;
    let program = trusted(&exe, "safix")?;
    if let Some(environment) = super::managed::environment()? {
        if environment
            .iter()
            .all(|(k, v)| env::var(k).as_ref() == Ok(v))
            && env::vars_os().all(|(k, _)| {
                k == "__CF_USER_TEXT_ENCODING"
                    || k.to_str().is_some_and(|k| environment.contains_key(k))
            })
        {
            return Ok(());
        }
        return Err(io(&program)(
            Command::new(&program)
                .args(env::args_os().skip(1))
                .env_clear()
                .envs(environment)
                .exec(),
        ));
    }
    let image = matches!(action, Action::Image(_));
    let early = matches!(action, Action::Early | Action::EarlySealed);
    let trusting = matches!(action, Action::Setup(_) | Action::Trust { .. });
    if env::var_os("PATH").as_deref() == Some(PATH.as_ref())
        && env::vars_os().all(|(key, value)| {
            matches!(key.to_str(), Some("PATH" | "__CF_USER_TEXT_ENCODING"))
                || (image && key == "SAFIX_IMAGE_SOURCE")
                || (early && key == "TMPDIR" && value == "/run")
                || (trusting && key == "SAFIX_TRUSTED_ROSTER")
        })
    {
        return Ok(());
    }
    if matches!(
        action,
        Action::Setup(_) | Action::UserStore(_, UserStore::Setup)
    ) {
        for name in [
            "sops",
            "age",
            "age-keygen",
            "ssh-to-age",
            "gpg",
            "ssh-keygen",
        ] {
            lookup(name)?;
        }
    }
    let mut command = Command::new(&program);
    command
        .args(env::args_os().skip(1))
        .env_clear()
        .env("PATH", PATH);
    if early {
        command.env("TMPDIR", "/run");
    }
    if trusting && let Some(pin) = env::var_os("SAFIX_TRUSTED_ROSTER") {
        command.env("SAFIX_TRUSTED_ROSTER", pin);
    }
    if image && let Some(source) = env::var_os("SAFIX_IMAGE_SOURCE") {
        command.env("SAFIX_IMAGE_SOURCE", source);
    }
    Err(io(&program)(command.exec()))
}
