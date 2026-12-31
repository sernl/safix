//! A local deployment reads data, never Git configuration, filters, hooks or a flake.

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

use rustix::fs::{Mode, OFlags, openat};

use super::{Bundle, Error, Result, fail, io};
use crate::declaration_file;

fn refuse(path: &Path) -> Error {
    fail(format!(
        "{} is not a trusted checkout path. Use a private checkout owned by the installing account with no links or writable group/other bits. For a machine: sudo install -d -m 700 /root/safix-source && sudo git clone --recurse-submodules <trusted-url> /root/safix-source. Or run safix bundle <machine> --output <bundle> as an ordinary user, review it and run sudo safix host update --from <bundle>.",
        path.display()
    ))
}

fn check(path: &Path, file: &File) -> Result<()> {
    let meta = file.metadata().map_err(io(path))?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(refuse(path));
    }
    Ok(())
}

fn open(path: &Path, root: &Path) -> Result<File> {
    let mut file = File::open("/").map_err(io(path))?;
    let mut prefix = std::path::PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        if component != Component::RootDir {
            let Component::Normal(name) = component else {
                return Err(refuse(&prefix));
            };
            file = openat(
                &file,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|_| refuse(&prefix))?;
        }
        let meta = file.metadata().map_err(io(&prefix))?;
        if !prefix.starts_with(root) && meta.uid() == 0 && meta.mode() & 0o022 == 0 {
            continue;
        }
        check(&prefix, &file)?;
    }
    Ok(file)
}

pub(super) fn build(from: &Path, subject: &str, machine: &str, user: bool) -> Result<Bundle> {
    let root = std::path::absolute(from).map_err(io(from))?;
    open(&root, &root)?;
    let need_bundle = || {
        fail(
            "a host checkout requires safix.toml with the built-in resolver. For a flake, run safix bundle on a trusted workstation and pass its directory to safix host update --from",
        )
    };
    if root
        .join(declaration_file::FILE_NAME)
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(need_bundle());
    }
    let declarations =
        declaration_file::load_checked(&root.join(declaration_file::FILE_NAME), &root, check)?;
    if declarations.resolver() == declaration_file::Resolver::Nix {
        return Err(need_bundle());
    }
    let nested = declaration_file::vault_relative(&declarations)?;
    let vault = match nested {
        None => root.clone(),
        Some(relative) => {
            let path = crate::workspace::beneath(&root, relative, false)?;
            if !path.starts_with(&root) {
                return Err(refuse(&path));
            }
            open(&path, &root)?;
            open(&path.join(".git"), &root)?;
            path
        }
    };
    let install =
        declaration_file::select_machine(&declarations, machine, user.then_some(subject))?;
    let bundle = Bundle::resolve(install, subject, Some(machine), user)?;
    let proof = if declarations.signing.required {
        Some(super::proof::Proof::collect(
            &bundle.target(),
            |in_vault, relative| {
                let base = if in_vault { &vault } else { &root };
                let path = crate::workspace::beneath(base, relative, in_vault && nested.is_some())?;
                if !path.try_exists().map_err(io(&path))? {
                    return Ok(None);
                }
                super::bundle::read_bounded(open(&path, &root)?, &path, super::bundle::LIMIT)
                    .map(Some)
            },
        )?)
    } else {
        None
    };
    bundle.pack(proof, |relative| {
        let path = crate::workspace::beneath(&vault, relative, nested.is_some())?;
        if !path.starts_with(&vault) {
            return Err(refuse(&path));
        }
        super::bundle::read_bounded(open(&path, &root)?, &path, super::bundle::LIMIT)
    })
}
