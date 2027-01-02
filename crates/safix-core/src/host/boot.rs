//! A kernel package and a host update must use the same private build filesystem.

pub(super) mod crypttab;
mod status;
pub(super) use status::Status;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use super::{
    Bundle, Host, Result, fail, io, json, mkdir, require, run, runtime, sync, units, unlink,
    sealed, write_new,
};
use crate::install::{self, Manifest, Phase};
use crate::progress::log;

const BUILD: &str = "/run/safix-build";
const EARLY: &str = "/etc/safix-initrd";
const IDENTITY: &str = "/etc/safix-initrd/identity.txt";
const DRACUT: &str = "/etc/dracut.conf.d/99-safix.conf";
const MODULE: &str = "/etc/safix-dracut/module-setup.sh";

#[derive(Serialize, Deserialize, Clone, Copy)]
enum Builder {
    Initramfs,
    Dracut,
}

// A string remains the explicitly accepted plaintext path. Older releases
// refuse the versioned object rather than embedding a credential as a key.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Identity {
    Plain(PathBuf),
    Sealed { tpm2_v1: PathBuf },
}

#[derive(Serialize, Deserialize)]
pub(super) struct Image {
    identity: Identity,
    builder: Builder,
}

fn check_identity(path: &Path) -> Result<crate::Secret> {
    let meta = path.symlink_metadata().map_err(io(path))?;
    if !path.is_absolute() || !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(fail(
            "initrd requires a separate, absolute, root-only age identity",
        ));
    }
    let value = crate::Secret::read_from(&mut File::open(path).map_err(io(path))?)?;
    let lines =
        std::str::from_utf8(value.expose()).map_err(|_| fail("expected one age identity"))?;
    let mut keys = lines
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    if !keys
        .next()
        .is_some_and(|line| line.starts_with("AGE-SECRET-KEY-"))
        || keys.next().is_some()
        || crate::identity::age_recipients_of(&value)?.len() != 1
    {
        return Err(fail(
            "initrd requires exactly one age identity, never an SSH host key",
        ));
    }
    Ok(value)
}

fn memory(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    if install::mount_entry_containing(
        &install::read_mountinfo()?,
        &path.canonicalize().map_err(io(path))?,
    )
    .is_some_and(|entry| install::copy_filesystem_acceptable(false, &entry))
    {
        return Ok(());
    }
    Err(fail(format!(
        "{} must be on ramfs or tmpfs with noswap; refusing to embed an identity",
        path.display()
    )))
}

// Both builders may leave their core tools installed. Ubuntu's dracut also
// ships update-initramfs, so check which package handles kernel updates.
fn uses_initramfs_tools() -> Result<bool> {
    if !install::available(Path::new("update-initramfs")) {
        return Ok(false);
    }
    let query = Path::new("/usr/bin/dpkg-query");
    if !query.exists() || !install::available(Path::new("dracut")) {
        return Ok(true);
    }
    let owner = Command::new(query)
        .args(["-S", "/usr/sbin/update-initramfs"])
        .output()
        .map_err(io(query))?;
    match owner.stdout.as_slice() {
        b"initramfs-tools: /usr/sbin/update-initramfs\n" if owner.status.success() => Ok(true),
        b"dracut: /usr/sbin/update-initramfs\n" if owner.status.success() => Ok(false),
        _ => Err(fail("cannot identify which package owns update-initramfs")),
    }
}

impl Image {
    pub(super) fn detect(
        path: PathBuf,
        protected: bool,
        progress: &dyn crate::progress::Progress,
    ) -> Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(fail("only Linux has an initrd phase"));
        }
        #[cfg(target_os = "linux")]
        {
            let mounts = install::read_mountinfo()?;
            let boot = Path::new("/boot");
            let entry =
                install::mount_entry_containing(&mounts, &boot.canonicalize().map_err(io(boot))?)
                    .ok_or_else(|| fail("cannot determine the filesystem for /boot"))?;
            if !protected && matches!(entry.filesystem, "vfat" | "msdos" | "exfat" | "fat") {
                return Err(fail(format!(
                    "--initrd-identity requires hard links and Unix modes on /boot (found {})",
                    entry.filesystem
                )));
            }
        }
        if Path::new("/boot/.safix-previous")
            .symlink_metadata()
            .is_ok()
        {
            return Err(fail(
                "review the existing /boot/.safix-previous recovery directory before setting up early boot",
            ));
        }
        for program in ["age-keygen", "mount", "umount", "sops", "age"] {
            require(program)?;
        }
        let builder = if uses_initramfs_tools()? {
            require("mkinitramfs")?;
            require("lsinitramfs")?;
            Builder::Initramfs
        } else {
            require("dracut")?;
            require("lsinitrd")?;
            Builder::Dracut
        };
        let usable = sealed::usable();
        let tpm = if usable { "usable" } else { "unavailable" };
        let detail = if protected {
            "Embed only a sealed credential. A disk copy cannot open it. No PIN or boot measurements: a stolen machine or another system booted on it can open it. Keep a recovery passphrase."
        } else {
            "Embed the separate age identity unencrypted in root-only boot images on disk."
        };
        log(
            progress,
            &format!("Boot builder: {}. TPM 2.0: {tpm}. {detail}", builder.name()),
        );
        if protected && !usable {
            return Err(crate::Error::BootIdentity {
                reason: "Cannot seal and reopen a credential. Check the TPM 2.0 device and systemd-creds support.",
            });
        }
        let identity = if protected {
            require("systemd-creds")?;
            sealed::verify_initrd(&path, None)?;
            Identity::Sealed { tpm2_v1: path }
        } else {
            check_identity(&path)?;
            Identity::Plain(path)
        };
        Ok(Self { identity, builder })
    }

    fn protected(&self) -> bool {
        matches!(self.identity, Identity::Sealed { .. })
    }

    pub(super) fn files(&self, files: &mut BTreeMap<PathBuf, String>) -> Result<()> {
        let exe = units::program()?;
        let search = super::tools::PATH;
        // OpenSSH looks up the invoking uid even for public verification.
        let account = r#"if [ ! -e "$tree/etc/passwd" ]; then
    echo 'root:x:0:0:root:/root:/bin/sh' >"$tree/etc/passwd" || exit 1
fi"#;
        // Dracut sources these hooks. Failure must not exit its init or trip errexit.
        let start = r#"#!/bin/sh
if [ "${1:-}" != prereqs ]; then
    if TMPDIR=/run /usr/bin/safix host early@MODE@ >/dev/null 2>&1; then
        echo 'safix: initrd installation succeeded' >/dev/kmsg || :
    else
        echo 'safix: initrd installation failed; continuing without early values' >/dev/kmsg ||
            echo 'safix: initrd installation failed; continuing without early values' >&2 || :
        echo 'safix: check the boot identity, TPM and entries; use the disk recovery passphrase.' >/dev/console || :
    fi
fi
"#.replace("@MODE@", if self.protected() { " tpm2" } else { "" });
        let end = r#"#!/bin/sh
if [ "${1:-}" != prereqs ]; then
    rm -f /etc/safix-initrd/identity.txt /etc/safix-initrd/identity.cred /run/safix-for-initrd ||
        echo 'safix: failed to retire initrd identity or link' >&2 || :
    if [ -d /run/safix.d-for-initrd ]; then
        if umount /run/safix.d-for-initrd; then
            rmdir /run/safix.d-for-initrd || echo 'safix: initrd store not empty' >&2 || :
        else
            echo 'safix: initrd store still mounted' >&2 || :
        fi
    fi
fi
"#;
        match self.builder {
            Builder::Initramfs => {
                files.insert(crypttab::SCRIPT.into(), crypttab::CONTENTS.to_owned());
                files.insert(
                    "/etc/initramfs-tools/conf.d/safix".into(),
                    format!("export TMPDIR={BUILD}\nUMASK=0077\numask 077\n"),
                );
                files.insert("/etc/initramfs-tools/hooks/safix".into(), format!(r#"#!/bin/sh
set -e
case ${{1:-}} in prereqs) exit 0;; esac
. /usr/share/initramfs-tools/hook-functions
export PATH={search}
'{exe}' host image "$DESTDIR"
copy_exec '{exe}' /usr/bin/safix
for tool in age sops; do copy_exec "$(command -v "$tool")" /usr/bin/$tool; done
if [ -f "$DESTDIR/etc/safix-initrd/identity.cred" ]; then
    copy_exec "$(command -v systemd-creds)" /usr/bin/systemd-creds
    for file in /usr/lib/*-linux-gnu/libtss2-*.so.* /usr/lib/*-linux-gnu/libcrypto.so.3; do
        copy_exec "$file"
    done
    force_load tpm_tis
    force_load tpm_crb
fi
if [ -f "$DESTDIR/etc/safix-initrd/accepted" ]; then
    copy_exec "$(command -v ssh-keygen)" /usr/bin/ssh-keygen
    tree=$DESTDIR
    {account}
fi
"#));
                files.insert(
                    "/etc/initramfs-tools/scripts/init-premount/safix".into(),
                    start,
                );
                files.insert(
                    "/etc/initramfs-tools/scripts/init-bottom/safix".into(),
                    end.into(),
                );
            }
            Builder::Dracut => {
                files.insert(DRACUT.into(), include_str!("dracut.conf").into());
                files.insert(MODULE.into(), format!(r#"#!/bin/bash
check() {{ return 0; }}
depends() {{ echo base; }}
install() {{
    local PATH={search}
    '{exe}' host image "$initdir" || exit 1
    inst '{exe}' /usr/bin/safix || exit 1
    inst_multiple age sops rmdir || exit 1
    if [ -f "$initdir/etc/safix-initrd/identity.cred" ]; then
        local libdir
        for libdir in /usr/lib/*-linux-gnu /usr/lib64 /usr/lib; do
            if [[ -f $libdir/libcrypto.so.3 && -f $libdir/libtss2-esys.so.0 ]]; then
                break
            fi
        done
        inst_multiple systemd-creds "$libdir"/libtss2-*.so.* "$libdir"/libcrypto.so.3 || exit 1
        instmods tpm_tis tpm_crb || exit 1
    fi
    if [ -f "$initdir/etc/safix-initrd/accepted" ]; then
        inst_multiple ssh-keygen || exit 1
        local tree=$initdir
        {account}
    fi
    inst_hook pre-udev 01 /etc/safix-dracut/start.sh || exit 1
    inst_hook pre-pivot 99 /etc/safix-dracut/end.sh || exit 1
}}
"#));
                files.insert("/etc/safix-dracut/start.sh".into(), start);
                files.insert("/etc/safix-dracut/end.sh".into(), end.into());
            }
        }
        Ok(())
    }

    pub(super) fn prepare() -> Result<()> {
        let info = fs::read_to_string("/proc/meminfo").map_err(io(Path::new("/proc/meminfo")))?;
        let capacity = info
            .lines()
            .find_map(|line| {
                line.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0);
        if capacity < 1024 * 1024 {
            return Err(fail(
                "initrd build needs at least 1 GiB of available memory",
            ));
        }
        let path = Path::new(BUILD);
        mkdir(path)?;
        #[cfg(target_os = "linux")]
        if install::mount_entry_at(&install::read_mountinfo()?, path).is_none() {
            run(Command::new("mount").args([
                "-t",
                "ramfs",
                "-o",
                "mode=0700,nodev,nosuid",
                "ramfs",
                BUILD,
            ]))?;
        }
        super::private(path)?;
        memory(path)
    }

    pub(super) fn release(&self) -> Result<()> {
        if Path::new(BUILD).exists() {
            runtime::unmount(Path::new(BUILD))?;
        }
        if matches!(self.builder, Builder::Dracut) {
            let dir = Path::new("/etc/safix-dracut");
            if dir.exists() {
                fs::remove_dir(dir).map_err(io(dir))?;
            }
        }
        Ok(())
    }

    pub(super) fn check_recipient(&self, expected: &str) -> Result<()> {
        self.checked_identity(Some(expected)).map(|_| ())
    }

    pub(super) fn verify(&self, manifest: &mut Manifest, bundle: &Bundle) -> Result<crate::Secret> {
        let path = match &self.identity {
            Identity::Plain(path) => {
                if !bundle.accepts_identity() {
                    return Err(fail("initrd values require installer.accept_unencrypted_identity"));
                }
                path
            }
            Identity::Sealed { tpm2_v1 } => tpm2_v1,
        };
        if manifest.age_key_file.as_ref().is_some_and(|key| {
            fs::canonicalize(key).ok() == path.canonicalize().ok()
        })
        {
            return Err(fail("use a separate identity for initrd"));
        }
        manifest.age_key_file = None;
        manifest.age_ssh_key_paths.clear();
        manifest.age_ssh_key_command = None;
        manifest.gnupg_home = None;
        let identity = self.checked_identity(bundle.initrd_recipient())?;
        if self.protected() {
            sealed::with_credential(identity.expose(), |key| {
                install::decrypt_documents(manifest, Some(key)).map(|_| ())
            })?;
        } else {
            install::decrypt_documents(manifest, Some(path))?;
        }
        Ok(identity)
    }

    pub(super) fn rebuild(&self, bundle: Option<&Path>) -> Result<()> {
        Self::prepare()?;
        let backup = Path::new("/boot/.safix-previous");
        mkdir(backup)?;
        let images = kernels(self.builder, bundle.is_none())?;
        for (kernel, path) in images {
            let name = path
                .file_name()
                .ok_or_else(|| fail("missing boot image name"))?;
            let next = backup.join("building");
            unlink(&next)?;
            write_new(&next, b"", 0o600)?;
            let mut command = match self.builder {
                Builder::Initramfs => {
                    let mut command = Command::new("mkinitramfs");
                    command.arg("-o").arg(&next).arg(kernel);
                    command
                }
                Builder::Dracut => {
                    let mut command = Command::new("dracut");
                    command.arg("--force").arg(&next).arg(kernel);
                    command
                }
            };
            command.env("TMPDIR", BUILD);
            if let Some(dir) = bundle {
                command.env("SAFIX_IMAGE_SOURCE", dir);
            }
            let result = run(&mut command).and_then(|()| {
                let has_identity = inspect(self.builder, &next, None)?;
                if has_identity != bundle.is_some() {
                    return Err(fail(
                        "boot image does not match the requested identity installation",
                    ));
                }
                let previous = backup.join(name);
                if bundle.is_some() && !previous.try_exists().map_err(io(&previous))? {
                    if self.protected() {
                        let saving = backup.join("saving");
                        unlink(&saving)?;
                        fs::copy(&path, &saving).map_err(io(&saving))?;
                        sync(&saving)?;
                        fs::rename(&saving, &previous).map_err(io(&previous))?;
                    } else {
                        fs::hard_link(&path, &previous).map_err(io(&previous))?;
                    }
                    sync(backup)?;
                }
                publish(&next, &path)
            });
            if result.is_err() {
                unlink(&next)?;
            }
            result?;
        }
        if bundle.is_none() {
            for entry in fs::read_dir(backup).map_err(io(backup))? {
                let path = entry.map_err(io(backup))?.path();
                if path
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"initr"))
                {
                    unlink(&path)?;
                }
            }
            fs::remove_dir(backup).map_err(io(backup))?;
        }
        Ok(())
    }
}

fn publish(next: &Path, path: &Path) -> Result<()> {
    let meta = next.symlink_metadata().map_err(io(next))?;
    if !meta.is_file() || meta.len() == 0 || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(fail("the new boot image is empty or not root-only"));
    }
    sync(next)?;
    fs::rename(next, path).map_err(io(path))?;
    sync(Path::new("/boot"))
}

fn inspect(builder: Builder, path: &Path, marker: Option<&str>) -> Result<bool> {
    let program = match builder {
        Builder::Initramfs => "lsinitramfs",
        Builder::Dracut => "lsinitrd",
    };
    let output = Command::new(program).arg(path).output().map_err(io(path))?;
    if !output.status.success() {
        return Err(fail(format!(
            "{program} could not inspect {}",
            path.display()
        )));
    }
    let mut identity = false;
    let mut current = marker.is_none();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        identity |= line.ends_with(&IDENTITY[1..]) || line.ends_with(&sealed::CREDENTIAL[1..]);
        current |= marker.is_some_and(|name| line.ends_with(name));
    }
    Ok(identity && current)
}

fn kernels(builder: Builder, removing: bool) -> Result<Vec<(String, PathBuf)>> {
    let root = Path::new("/boot");
    let mut images = Vec::new();
    for entry in fs::read_dir(root).map_err(io(root))? {
        let path = entry.map_err(io(root))?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.starts_with("initr") || !path.symlink_metadata().map_err(io(&path))?.is_file() {
            continue;
        }
        let version = name
            .strip_prefix("initrd.img-")
            .or_else(|| name.strip_prefix("initramfs-")?.strip_suffix(".img"));
        if let Some(kernel) = version.filter(|v| {
            !v.is_empty() && !v.contains("rescue") && Path::new("/lib/modules").join(v).is_dir()
        }) {
            images.push((kernel.to_owned(), path));
        } else {
            let note = if removing {
                match inspect(builder, &path, None) {
                    Ok(true) => "still contains the safix identity; secure or remove this image",
                    Ok(false) => "does not contain the safix identity",
                    Err(_) => "could not inspect; check for the safix identity manually",
                }
            } else {
                "not managed by safix"
            };
            crate::terminal::say!("safix: skipping {}: {note}", path.display());
        }
    }
    if images.is_empty() {
        return Err(fail(
            "no supported /boot kernel images; unified and rescue images are not supported",
        ));
    }
    Ok(images)
}

pub(super) fn populate(host: &Host<'_>, tree: &Path) -> Result<()> {
    let config = host.config()?;
    let image = config
        .initrd
        .as_ref()
        .ok_or_else(|| fail("no initrd identity was accepted at setup"))?;
    let tree = tree.canonicalize().map_err(io(tree))?;
    memory(&tree)?;
    if !tree.starts_with(BUILD) || tree == Path::new(BUILD) {
        return Err(fail(
            "the build directory is outside the private initrd mount",
        ));
    }
    let source = match std::env::var_os("SAFIX_IMAGE_SOURCE") {
        Some(value) => PathBuf::from(value),
        None => host
            .current()?
            .ok_or_else(|| fail("deploy a bundle before building a boot image"))?,
    };
    let bundle = Bundle::open(&source)?;
    config.check_target(&bundle, false)?;
    host.image_source(&source, &bundle)?;
    let snapshot = bundle.snapshot()?;
    let mut manifest = bundle
        .phases(snapshot.as_ref().map_or(&source, |dir| &dir.0))
        .into_iter()
        .find(|manifest| {
            manifest
                .secrets
                .first()
                .is_some_and(|s| s.needed_for == Phase::Initrd)
        })
        .ok_or_else(|| fail("no initrd entries; remove the hook before retiring this phase"))?;
    let key = image.verify(&mut manifest, &bundle)?;
    let directory = tree.join(&EARLY[1..]);
    mkdir(&directory)?;
    memory(&directory)?;
    for entry in &mut manifest.secrets {
        let name = entry
            .sops_file
            .file_name()
            .ok_or_else(|| fail("missing ciphertext file name"))?;
        let path = directory.join(name);
        let target = Path::new(EARLY).join(name);
        if !path.exists() {
            write_new(
                &path,
                bundle.blob(
                    name.to_str()
                        .ok_or_else(|| fail("invalid ciphertext name"))?,
                )?,
                0o600,
            )?;
        }
        entry.sops_file = target;
    }
    if !image.protected() {
        manifest.age_key_file = Some(IDENTITY.to_owned());
    }
    if bundle.verified.is_some() {
        bundle.save_early(&directory)?;
    } else {
        write_new(&directory.join("manifest.json"), &json(&manifest)?, 0o600)?;
        write_new(&directory.join("unsigned"), b"", 0o600)?;
    }
    let file = if image.protected() { "identity.cred" } else { "identity.txt" };
    write_new(&directory.join(file), key.expose(), 0o600)?;
    let marker = status::marker(&bundle.fingerprint()?, &key);
    write_new(&directory.join(marker), b"", 0o600)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(io(&directory))?;
    log(
        host.progress,
        "Included the accepted identity in the boot image.",
    );
    Ok(())
}

pub(super) fn early(progress: &dyn crate::progress::Progress, protected: bool) -> Result<()> {
    let directory = Path::new(EARLY);
    let options = install::Options {
        ignore_passwd: true,
        ..install::Options::default()
    };
    if directory
        .join("unsigned")
        .try_exists()
        .map_err(io(directory))?
        && !directory
            .join("bundle.json")
            .try_exists()
            .map_err(io(directory))?
    {
        let path = directory.join("manifest.json");
        return if protected {
            sealed::early_manifest(&path, progress)
        } else {
            install::run(&path, &options, progress)
        };
    }
    let bundle = Bundle::open_early(directory)?;
    let snapshot = bundle
        .snapshot()?
        .ok_or_else(|| fail("missing signed initrd documents"))?;
    let mut manifest = bundle
        .phases(&snapshot.0)
        .into_iter()
        .find(|m| {
            m.secrets
                .first()
                .is_some_and(|s| s.needed_for == Phase::Initrd)
        })
        .ok_or_else(|| fail("missing initrd phase"))?;
    if protected {
        return sealed::open(Path::new(sealed::CREDENTIAL), |key| {
            manifest.age_key_file = Some(key.display().to_string());
            manifest.age_ssh_key_paths.clear();
            manifest.age_ssh_key_command = None;
            manifest.gnupg_home = None;
            install::install(manifest, options, progress, None, |_, _, _| Ok(()))
        });
    }
    manifest.age_key_file = Some(IDENTITY.to_owned());
    manifest.age_ssh_key_paths.clear();
    manifest.age_ssh_key_command = None;
    manifest.gnupg_home = None;
    install::install(manifest, options, progress, None, |_, _, _| Ok(()))
}
