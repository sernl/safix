//! Every component below the checkout is opened relative to a pinned directory.
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::FILE_NAME;
use crate::{Error, Result};
use rustix::fs::{Mode, OFlags, openat};

pub(super) fn linked(component: &str) -> Error {
    Error::DeclarationExtendsUnresolvable {
        file: component.to_owned(),
        target: component.to_owned(),
        reason: "is a symbolic link; use a regular declaration file or write the real path in extends",
    }
}

pub(super) type Check = fn(&Path, &File) -> Result<()>;

pub(super) struct Source {
    pub path: PathBuf,
    file: File,
}

impl Source {
    pub fn open(
        root: &Path,
        relative: &Path,
        from: &str,
        target: &str,
        check: Check,
    ) -> Result<Self> {
        let refuse = |reason| Error::DeclarationExtendsUnresolvable {
            file: from.to_owned(),
            target: target.to_owned(),
            reason,
        };
        let outside = || refuse("resolves outside the repository");
        let mut path = PathBuf::new();
        let mut directory = File::open(root).map_err(|_| Error::NotInsideRepository)?;
        check(root, &directory)?;
        let mut parents = Vec::new();
        let open = |parent: &File, component: &std::ffi::OsStr, path: &Path| {
            openat(
                parent,
                component,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|err| match err {
                rustix::io::Errno::LOOP => linked(&path.to_string_lossy()),
                rustix::io::Errno::NOENT => refuse("does not exist"),
                _ => refuse("cannot be opened"),
            })
        };
        for part in relative.components() {
            match part {
                Component::Normal(component) => {
                    path.push(component);
                    let next = open(&directory, component, &path)?;
                    check(&root.join(&path), &next)?;
                    parents.push(directory);
                    directory = next;
                }
                Component::ParentDir => {
                    directory = parents.pop().ok_or_else(outside)?;
                    path.pop();
                }
                Component::CurDir => (),
                _ => return Err(outside()),
            }
        }
        if directory.metadata().is_ok_and(|m| m.is_dir()) {
            path.push(FILE_NAME);
            directory = open(&directory, FILE_NAME.as_ref(), &path)?;
            check(&root.join(&path), &directory)?;
        }
        if !directory.metadata().is_ok_and(|m| m.is_file()) {
            return Err(refuse("is not a regular declaration file"));
        }
        Ok(Self {
            path: root.join(path),
            file: directory,
        })
    }
    pub fn read(&mut self, name: &str) -> Result<String> {
        let mut text = String::new();
        self.file
            .read_to_string(&mut text)
            .map_err(|_| Error::DeclarationExtendsUnresolvable {
                file: name.to_owned(),
                target: name.to_owned(),
                reason: "cannot be read",
            })?;
        Ok(text)
    }
}
