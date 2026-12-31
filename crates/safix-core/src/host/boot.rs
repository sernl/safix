//! A kernel package and a host update must use the same private build filesystem.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use super::{
    Bundle, Host, Result, fail, io, json, mkdir, require, run, runtime, sync, units, unlink,
    write_new,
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

#[derive(Serialize, Deserialize)]
pub(super) struct Image {
    identity: PathBuf,
    builder: Builder,
}

fn check_identity(path: &Path) -> Result<()> {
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
    Ok(())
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

impl Image {
    pub(super) fn detect(identity: PathBuf) -> Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(fail("only Linux has an initrd phase"));
        }
        for program in ["age-keygen", "mount", "umount", "sops", "age"] {
            require(program)?;
        }
        check_identity(&identity)?;
        let builder = if install::available(Path::new("mkinitramfs")) {
            require("update-initramfs")?;
            Builder::Initramfs
        } else {
            require("dracut")?;
            Builder::Dracut
        };
        Ok(Self { identity, builder })
    }

    pub(super) fn files(&self, files: &mut BTreeMap<PathBuf, String>) -> Result<()> {
        let exe = units::program()?;
        let search = super::tools::PATH;
        // Dracut sources these hooks. Failure must not exit its init or trip errexit.
        let start = r#"#!/bin/sh
if [ "${1:-}" != prereqs ]; then
    if /usr/bin/safix install --ignore-passwd /etc/safix-initrd/manifest.json >/dev/null 2>&1; then
        echo 'safix: initrd installation succeeded' >/dev/kmsg || :
    else
        echo 'safix: initrd installation failed; continuing without early values' >/dev/kmsg ||
            echo 'safix: initrd installation failed; continuing without early values' >&2 || :
    fi
fi
"#;
        let end = r#"#!/bin/sh
if [ "${1:-}" != prereqs ]; then
    rm -f /etc/safix-initrd/identity.txt /run/safix-for-initrd ||
        echo 'safix: failed to retire initrd identity or link' >&2 || :
    if [ -d /run/safix.d-for-initrd ]; then
        umount /run/safix.d-for-initrd ||
            echo 'safix: initrd store still mounted' >&2 || :
    fi
fi
"#;
        match self.builder {
            Builder::Initramfs => {
                files.insert(
                    "/etc/initramfs-tools/conf.d/safix".into(),
                    format!("export TMPDIR={BUILD}\nUMASK=0077\numask 077\n"),
                );
                files.insert("/etc/initramfs-tools/hooks/safix".into(), format!("#!/bin/sh\nset -e\ncase ${{1:-}} in prereqs) exit 0;; esac\n. /usr/share/initramfs-tools/hook-functions\nexport PATH={search}\n'{exe}' host image \"$DESTDIR\"\ncopy_exec '{exe}' /usr/bin/safix\nfor tool in age sops; do copy_exec \"$(command -v \"$tool\")\" /usr/bin/$tool; done\n"));
                files.insert(
                    "/etc/initramfs-tools/scripts/init-premount/safix".into(),
                    start.into(),
                );
                files.insert(
                    "/etc/initramfs-tools/scripts/init-bottom/safix".into(),
                    end.into(),
                );
            }
            Builder::Dracut => {
                files.insert(DRACUT.into(), include_str!("dracut.conf").into());
                files.insert(MODULE.into(), format!("#!/bin/bash\ncheck() {{ return 0; }}\ndepends() {{ echo base; }}\ninstall() {{\n    local PATH={search}\n    '{exe}' host image \"$initdir\" || exit 1\n    inst '{exe}' /usr/bin/safix || exit 1\n    inst_multiple age sops || exit 1\n    inst_hook pre-udev 01 /etc/safix-dracut/start.sh || exit 1\n    inst_hook pre-pivot 99 /etc/safix-dracut/end.sh || exit 1\n}}\n"));
                files.insert("/etc/safix-dracut/start.sh".into(), start.into());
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
            fs::remove_dir(dir).map_err(io(dir))?;
        }
        Ok(())
    }

    pub(super) fn verify(&self, manifest: &mut Manifest) -> Result<()> {
        check_identity(&self.identity)?;
        if manifest
            .age_key_file
            .as_ref()
            .is_some_and(|key| fs::canonicalize(key).ok() == self.identity.canonicalize().ok())
        {
            return Err(fail("use a separate identity for initrd"));
        }
        manifest.age_key_file = Some(self.identity.display().to_string());
        manifest.age_ssh_key_paths.clear();
        manifest.age_ssh_key_command = None;
        manifest.gnupg_home = None;
        let _documents = install::decrypt_documents(manifest, Some(&self.identity))?;
        Ok(())
    }

    pub(super) fn rebuild(&self, bundle: Option<&Path>) -> Result<()> {
        Self::prepare()?;
        let images = kernels()?;
        for (kernel, path) in images {
            let next = path.with_extension("safix-new");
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
            let result = run(&mut command).and_then(|()| publish(&next, &path));
            if result.is_err() {
                unlink(&next)?;
            }
            result?;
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

fn kernels() -> Result<Vec<(String, PathBuf)>> {
    let root = Path::new("/boot");
    let mut images = Vec::new();
    for entry in fs::read_dir(root).map_err(io(root))? {
        let path = entry.map_err(io(root))?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if let Some(kernel) = name
            .strip_prefix("initrd.img-")
            .or_else(|| name.strip_prefix("initramfs-")?.strip_suffix(".img"))
        {
            if !Path::new("/lib/modules").join(kernel).is_dir()
                || !path.symlink_metadata().map_err(io(&path))?.is_file()
                || name.contains("rescue")
            {
                return Err(fail(format!(
                    "review unsupported boot image or backup {} before rebuilding",
                    path.display()
                )));
            }
            images.push((kernel.to_owned(), path));
        } else if name.starts_with("initr") && !path.is_symlink() {
            return Err(fail(format!(
                "review remaining boot image {}",
                path.display()
            )));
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
    let mut manifest = bundle
        .phases(&source)
        .into_iter()
        .find(|manifest| {
            manifest
                .secrets
                .first()
                .is_some_and(|s| s.needed_for == Phase::Initrd)
        })
        .ok_or_else(|| fail("no initrd entries; remove the hook before retiring this phase"))?;
    if !bundle.accepts_identity() {
        return Err(fail("installer.accept_unencrypted_identity is required"));
    }
    image.verify(&mut manifest)?;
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
                &fs::read(&entry.sops_file).map_err(io(&entry.sops_file))?,
                0o600,
            )?;
        }
        entry.sops_file = target;
    }
    manifest.age_key_file = Some(IDENTITY.to_owned());
    write_new(&directory.join("manifest.json"), &json(&manifest)?, 0o600)?;
    let key =
        crate::Secret::read_from(&mut File::open(&image.identity).map_err(io(&image.identity))?)?;
    write_new(&directory.join("identity.txt"), key.expose(), 0o600)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(io(&directory))?;
    log(
        host.progress,
        "Included the accepted identity in the boot image.",
    );
    Ok(())
}
