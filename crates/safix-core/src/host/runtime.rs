//! Runtime storage and identities are selected on the host, never on the sender.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Config, Host, Result, bundle::Bundle, fail, io, require, run, unlink};
use crate::install::{self, Delivery, Manifest, Phase};
use crate::progress::{Progress, log};

const SSH: &str = "/etc/ssh/ssh_host_ed25519_key";
const RSA: &str = "/etc/ssh/ssh_host_rsa_key";

pub(super) fn check_ssh(line: &str) -> Result<()> {
    use crate::recipient::{self, Plugins, Role};
    recipient::refuse(line, &Plugins::default(), Role::Primary)?;
    Ok(())
}

pub(super) fn require_converter() -> Result<()> {
    if !install::available(&install::ssh_to_age_binary()) {
        return Err(fail(
            "install ssh-to-age for a converted age recipient, or declare the ssh-ed25519 public host key and run safix fix",
        ));
    }
    Ok(())
}

fn public(key: &str) -> Result<String> {
    let path = PathBuf::from(format!("{key}.pub"));
    let text = fs::read_to_string(&path).map_err(io(&path))?;
    if !matches!(
        crate::openssh_key::public_line(&text),
        Some(crate::openssh_key::PublicKey::Rsa { .. } | crate::openssh_key::PublicKey::Ed25519(_))
    ) {
        return Err(fail(format!(
            "{} is not an ssh-ed25519 or ssh-rsa public host key",
            path.display()
        )));
    }
    check_ssh(&text)?;
    Ok(text
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" "))
}

pub(super) fn show_ssh(progress: &dyn Progress) -> Result<()> {
    if let Some(key) = [SSH, RSA].into_iter().find(|key| Path::new(key).exists()) {
        log(
            progress,
            "Declare this public host key as the machine recipient:",
        );
        log(progress, &public(key)?);
    } else {
        log(
            progress,
            "No SSH host key; declare an identity file or use host setup --generate-key.",
        );
    }
    Ok(())
}

pub(super) fn identity(host: &Host<'_>, generated: bool, bundle: &Bundle) -> Result<Manifest> {
    let default_ssh = bundle.default_ssh();
    let mut manifest = bundle.manifest.clone();
    if generated {
        manifest.age_key_file = Some(host.key().display().to_string());
    } else if host.user && manifest.age_key_file.is_none() && default_ssh {
        let key = crate::keygen::identity_file();
        if key.is_file() {
            manifest.age_key_file = Some(key.display().to_string());
        }
    }
    if !host.user
        && default_ssh
        && manifest.age_key_file.is_none()
        && manifest.age_ssh_key_command.is_none()
        && manifest.gnupg_home.is_none()
    {
        for key in [SSH, RSA] {
            if Path::new(key).is_file() {
                manifest.age_ssh_key_paths.push(key.into());
            }
        }
    }
    if let Some(machine) = &manifest.pending_machine {
        return Err(crate::pending::refuse(
            &manifest,
            machine,
            &install::ssh_to_age_binary(),
            host.progress,
        ));
    }
    if let Some(command) = &manifest.age_ssh_key_command {
        require(
            command
                .first()
                .ok_or_else(|| fail("missing SSH identity command"))?,
        )?;
        require_converter()?;
    }
    if manifest.gnupg_home.is_some() {
        require("gpg")?;
    }
    for entry in &manifest.secrets {
        require(if entry.format == crate::ciphertext::Format::Age {
            "age"
        } else {
            "sops"
        })?;
    }
    if manifest.gnupg_home.is_none() {
        check_keys(host, &manifest, bundle)?;
    }
    Ok(manifest)
}

fn check_keys(host: &Host<'_>, manifest: &Manifest, bundle: &Bundle) -> Result<()> {
    let converter = install::ssh_to_age_binary();
    let mut keys = crate::pending::host_recipients(manifest, &converter, host.progress);
    for key in &manifest.age_ssh_key_paths {
        if Path::new(key).is_file() {
            let line = public(key)?;
            if !keys.contains(&line) {
                keys.push(line);
            }
        }
    }
    if !bundle.covered_by(&keys)? {
        for key in &keys {
            log(host.progress, &format!("This host's recipient: {key}"));
        }
        if keys.iter().any(|key| key.starts_with("ssh-ed25519 ")) && !install::available(&converter)
        {
            return Err(fail(
                "no matching recipient; a missing converter may be why. Install ssh-to-age, or declare the ssh-ed25519 public host key and run safix fix",
            ));
        }
        return Err(fail(
            "the bundle is encrypted for another key; verify the host recipient and run safix fix",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn warn(host: &Host<'_>, accepted: bool) {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    let swaps = read("/proc/swaps");
    let unprotected = swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .any(|device| {
            if device.starts_with("/dev/zram") {
                return false;
            }
            let Ok(path) = fs::canonicalize(device) else {
                return true;
            };
            let Some(name) = path.file_name() else {
                return true;
            };
            !fs::read_to_string(Path::new("/sys/class/block").join(name).join("dm/uuid"))
                .is_ok_and(|uuid| uuid.starts_with("CRYPT-"))
        });
    if host.user && unprotected {
        log(
            host.progress,
            "safix: pages from this user's tmpfs can reach swap not known to be encrypted.",
        );
    }
    let params = read("/proc/cmdline");
    let locked = read("/sys/kernel/security/lockdown");
    if accepted
        || locked.contains("[integrity]")
        || locked.contains("[confidentiality]")
        || params
            .split_whitespace()
            .any(|s| matches!(s, "nohibernate" | "hibernate=no"))
    {
        return;
    }
    if read("/sys/power/state")
        .split_whitespace()
        .any(|s| s == "disk")
        && (unprotected || params.split_whitespace().any(|s| s.starts_with("resume=")))
    {
        log(
            host.progress,
            "safix: hibernation can write installed values to the resume device, even from ramfs. Encrypt it or disable hibernation.",
        );
    }
}

pub(super) fn prepare(host: &Host<'_>, config: &Config) -> Result<()> {
    if host.user {
        directory(host, config)?;
    }
    if let Some(image) = &config.initrd {
        image.prepare()?;
    }
    Ok(())
}

pub(super) fn directory(host: &Host<'_>, config: &Config) -> Result<String> {
    if !host.user {
        return Ok(String::new());
    }
    #[cfg(target_os = "macos")]
    if !config.disk {
        return super::darwin::mount(&host.root);
    }
    #[cfg(target_os = "linux")]
    if config.disk {
        return Err(fail("disk stores are not supported on Linux"));
    }
    let runtime = install::runtime_directory()?;
    let path = Path::new(&runtime);
    super::private(path)?;
    #[cfg(target_os = "linux")]
    if !path.is_absolute()
        || !install::mount_entry_containing(
            &install::read_mountinfo()?,
            &path.canonicalize().map_err(io(path))?,
        )
        .is_some_and(|entry| install::copy_filesystem_acceptable(true, &entry))
    {
        return Err(fail("XDG_RUNTIME_DIR must be on tmpfs or ramfs"));
    }
    Ok(runtime)
}

pub(super) fn localize(manifest: &mut Manifest, runtime: &str) {
    if manifest.user_mode {
        install::expand_user_paths(manifest, runtime);
    } else if cfg!(target_os = "macos") {
        let replace = |s: &mut String| {
            if s.starts_with("/run/") {
                s.insert_str(0, "/var");
            }
        };
        replace(&mut manifest.secrets_mount_point);
        replace(&mut manifest.symlink_path);
        for entry in &mut manifest.secrets {
            replace(&mut entry.path);
        }
        for entry in &mut manifest.templates {
            replace(&mut entry.path);
        }
    }
}

pub(super) fn check(host: &Host<'_>, bundle: &Bundle) -> Result<()> {
    #[cfg(target_os = "linux")]
    warn(host, bundle.accepts_hibernation());
    if cfg!(target_os = "macos")
        && bundle
            .manifest
            .secrets
            .iter()
            .any(|s| s.needed_for != Phase::Services)
    {
        return Err(fail(
            "macOS has no Linux users, activation, initrd or bootloader phase",
        ));
    }
    if bundle.has(Phase::Bootloader) {
        if !bundle.accepts_boot() {
            return Err(fail("bootloader values require accept_unencrypted_boot"));
        }
        require("update-grub")?;
    }
    if bundle.has(Phase::Initrd) && !bundle.accepts_identity() {
        return Err(fail(
            "initrd values require installer.accept_unencrypted_identity",
        ));
    }
    if !host.user {
        require("umount")?;
    }
    Ok(())
}

pub(super) fn links(manifest: &Manifest) -> impl Iterator<Item = (&str, &str)> {
    manifest
        .secrets
        .iter()
        .map(|e| (&e.name, &e.path, e.delivery))
        .chain(
            manifest
                .templates
                .iter()
                .map(|e| (&e.name, &e.path, e.delivery)),
        )
        .filter(|(_, _, delivery)| *delivery == Delivery::Link)
        .map(|(name, path, _)| (name.as_str(), path.as_str()))
}

pub(super) fn clean(manifest: &Manifest) -> Result<()> {
    let mount = Path::new(&manifest.secrets_mount_point);
    let root = Path::new(&manifest.symlink_path);
    for (name, path) in links(manifest) {
        if fs::read_link(path).is_ok_and(|target| target == root.join(name)) {
            unlink(Path::new(path))?;
        }
    }
    if fs::read_link(root).is_ok_and(|target| target.parent() == Some(mount)) {
        unlink(root)?;
    }
    if !mount.try_exists().map_err(io(mount))? {
        return Ok(());
    }
    if !mount.symlink_metadata().map_err(io(mount))?.is_dir() {
        return Err(fail("store replaced by a link or file"));
    }
    if manifest.user_mode {
        install::erase_copies(mount)?;
        fs::remove_dir_all(mount).map_err(io(mount))?;
    } else {
        unmount(mount)?;
    }
    Ok(())
}

pub(super) fn unmount(path: &Path) -> Result<()> {
    let canonical = path.canonicalize().map_err(io(path))?;
    #[cfg(target_os = "linux")]
    let mounted = install::store_already_mounted(
        true,
        install::mount_entry_at(&install::read_mountinfo()?, &canonical).as_ref(),
    );
    #[cfg(target_os = "macos")]
    let mounted = install::darwin_store_at(path, &canonical)?;
    if mounted {
        install::erase_copies(path)?;
        run(Command::new("umount").arg(path))?;
    }
    fs::remove_dir(path).map_err(io(path))
}

pub(super) fn release(host: &Host<'_>, config: &Config) -> Result<()> {
    if let Some(image) = &config.initrd {
        image.release()?;
    }
    if host.user && !config.disk {
        #[cfg(target_os = "macos")]
        super::darwin::detach(&host.root)?;
    }
    Ok(())
}
