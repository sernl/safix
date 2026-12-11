//! The names an evaluation produced, kept for the next Tab.
//!
//! One file per repository and evaluation target, under
//! `$XDG_CACHE_HOME/safix/completion/` or `$HOME/.cache/safix/completion/`,
//! named by a digest so the listing reveals neither the repository nor a name.
//! The directories are `0700` and the file `0600`, written under a temporary
//! name and renamed into place. A directory or file that another user owns or
//! could write is neither read nor written, and a cache directory that
//! resolves inside the repository or the vault is never used, so names never
//! become a candidate for a commit. `SAFIX_COMPLETION_CACHE=off` turns the
//! whole of it off.
//!
//! A file is used only while its key matches. For a flake the key is the
//! command's version, the evaluator, the repository, the current commit, the
//! status of every tracked path and the size, time and inode of each changed
//! one: what a git flake evaluates, short of reading the files. An entry file
//! may import from anywhere, so a file filled from one also expires after
//! [`ENTRY_LIFETIME`].

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use safix_core::digest::sha256_hex;
use safix_core::git::Git;
use safix_core::nix::{Attribute, Nix};
use serde_json::{Map, Value};

use super::names::Names;

/// How long a cache filled from an entry file is trusted, in seconds.
pub(super) const ENTRY_LIFETIME: u64 = 600;

/// The layout this reads and writes.
const FORMAT: u64 = 1;

/// The variable that switches the cache off.
const SWITCH: &str = "SAFIX_COMPLETION_CACHE";

/// One repository's cached names.
pub(super) struct Cache {
    path: PathBuf,
    key: String,
    names: BTreeMap<String, Names>,
    changed: bool,
}

/// The cache directory the basedir specification names, when it names one.
fn cache_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|home| home.join(".cache"))
        })
}

/// A path with its longest existing ancestor resolved through symlinks.
fn resolved(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut existing = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(existing) {
            return missing
                .iter()
                .rev()
                .fold(real, |into, part| into.join(part));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(part)) => {
                missing.push(part.to_owned());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Whether a file or directory belongs to this user alone.
fn private(metadata: &std::fs::Metadata) -> bool {
    metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode().trailing_zeros() >= 6
}

/// Size, modification time and inode, or `absent`.
fn stat(path: &Path) -> String {
    std::fs::symlink_metadata(path).map_or_else(
        |_| "absent".to_owned(),
        |metadata| {
            format!(
                "{}:{}:{}:{}",
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ino()
            )
        },
    )
}

/// The digest of these fields, each ended by a NUL so no two lists of fields
/// can run together into the same bytes.
fn digest<'a>(fields: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut material = Vec::new();
    for field in fields {
        material.extend_from_slice(field);
        material.push(0);
    }
    sha256_hex(&material)
}

/// What the cache for this repository and target is keyed on, or `None` when
/// git cannot say what the tree holds.
fn key(root: &Path, nix: &Nix, git: &Git) -> Option<String> {
    let state = git.tracked_state(root)?;
    let root_text = resolved(root);
    let mut fields: Vec<Vec<u8>> = vec![
        env!("CARGO_PKG_VERSION").as_bytes().to_vec(),
        nix.program().as_os_str().as_encoded_bytes().to_vec(),
        root_text.as_os_str().as_encoded_bytes().to_vec(),
    ];
    match nix.entry() {
        None => fields.push(b"flake".to_vec()),
        Some(entry) => {
            let entry = resolved(&std::path::absolute(entry).ok()?);
            fields.push(b"entry".to_vec());
            fields.push(entry.as_os_str().as_encoded_bytes().to_vec());
            fields.push(stat(&entry).into_bytes());
            fields.push(
                std::env::var_os("NIX_PATH")
                    .unwrap_or_default()
                    .as_encoded_bytes()
                    .to_vec(),
            );
            fields.push(nix.nixpkgs().unwrap_or_default().as_bytes().to_vec());
        }
    }
    fields.push(state.head.into_bytes());
    fields.push(state.status);
    for path in &state.changed {
        fields.push(path.as_os_str().as_encoded_bytes().to_vec());
        fields.push(stat(&root.join(path)).into_bytes());
    }
    Some(digest(fields.iter().map(Vec::as_slice)))
}

/// Seconds since the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The names a file holds, when it holds them under this key and is still
/// within its lifetime.
fn decode(text: &str, key: &str, expires: bool) -> BTreeMap<String, Names> {
    let Ok(document) = serde_json::from_str::<Value>(text) else {
        return BTreeMap::new();
    };
    let current = document.get("format").and_then(Value::as_u64) == Some(FORMAT)
        && document.get("key").and_then(Value::as_str) == Some(key)
        && (!expires
            || document
                .get("written")
                .and_then(Value::as_u64)
                .is_some_and(|written| written.saturating_add(ENTRY_LIFETIME) >= now()));
    if !current {
        return BTreeMap::new();
    }
    let mut names = BTreeMap::new();
    for (attribute, groups) in document
        .get("names")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let mut held = Names::new();
        for (group, list) in groups.as_object().into_iter().flatten() {
            let list = list
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|name| super::inert(name))
                .map(str::to_owned)
                .collect();
            held.insert(group.clone(), list);
        }
        names.insert(attribute.clone(), held);
    }
    names
}

impl Cache {
    /// This repository's cache, read if it is current, or `None` when caching
    /// is off, unsafe here, or has no key to go by.
    pub(super) fn open(root: &Path, nix: &Nix, git: &Git) -> Option<Self> {
        if std::env::var_os(SWITCH).is_some_and(|value| value == "off") {
            return None;
        }
        let parent = cache_home()?.join("safix");
        let directory = parent.join("completion");
        let real = resolved(&directory);
        let forbidden = std::iter::once(root.to_path_buf())
            .chain(std::env::var_os("SAFIX_VAULT_ROOT").map(PathBuf::from))
            .any(|inside| real.starts_with(resolved(&inside)));
        if forbidden {
            return None;
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .ok()?;
        for held in [&parent, &directory] {
            if !private(&std::fs::metadata(held).ok()?) {
                return None;
            }
        }

        let key = key(root, nix, git)?;
        let target = nix
            .entry()
            .and_then(|entry| std::path::absolute(entry).ok())
            .map(|entry| resolved(&entry))
            .unwrap_or_default();
        let name = digest([
            resolved(root).as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
        ]);
        let path = directory.join(name);

        let names = match std::fs::File::open(&path) {
            Ok(mut file) => {
                if !private(&file.metadata().ok()?) {
                    return None;
                }
                let mut text = String::new();
                file.read_to_string(&mut text).ok()?;
                decode(&text, &key, nix.entry().is_some())
            }
            Err(_) => BTreeMap::new(),
        };
        Some(Self {
            path,
            key,
            names,
            changed: false,
        })
    }

    /// One attribute's names, when the cache holds them.
    pub(super) fn get(&self, attribute: Attribute) -> Option<&Names> {
        self.names.get(attribute.as_str())
    }

    /// Hold one attribute's names, to be written by [`Cache::store`].
    pub(super) fn put(&mut self, attribute: Attribute, names: Names) {
        self.names.insert(attribute.as_str().to_owned(), names);
        self.changed = true;
    }

    /// Write what was added, under a temporary name and then renamed, so no
    /// reader sees half a file and the file is never wider than `0600`.
    pub(super) fn store(self) {
        if !self.changed {
            return;
        }
        let mut groups = Map::new();
        for (attribute, names) in &self.names {
            let mut held = Map::new();
            for (group, list) in names {
                let list = list
                    .iter()
                    .filter(|name| super::inert(name))
                    .map(|name| Value::String(name.clone()))
                    .collect();
                held.insert(group.clone(), Value::Array(list));
            }
            groups.insert(attribute.clone(), Value::Object(held));
        }
        let mut document = Map::new();
        document.insert("format".to_owned(), Value::from(FORMAT));
        document.insert("key".to_owned(), Value::String(self.key.clone()));
        document.insert("written".to_owned(), Value::from(now()));
        document.insert("names".to_owned(), Value::Object(groups));
        let text = Value::Object(document).to_string();

        let Some(name) = self.path.file_name() else {
            return;
        };
        let mut temporary_name = std::ffi::OsString::from(".");
        temporary_name.push(name);
        temporary_name.push(format!(".{}", std::process::id()));
        let temporary = self.path.with_file_name(temporary_name);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .and_then(|mut file| file.write_all(text.as_bytes()));
        if written.is_ok() {
            if std::fs::rename(&temporary, &self.path).is_err() {
                let _ = std::fs::remove_file(&temporary);
            }
        } else {
            let _ = std::fs::remove_file(&temporary);
        }
    }
}
