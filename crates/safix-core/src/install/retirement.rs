//! A module can disappear on a switch. Its stop job has no new manifest,
//! and the old one cannot say which files the last successful run placed.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    COPY_DIRECTORY, COPY_RECORD, Delivery, Manifest, ManifestSecret, Result, layout_error,
    unwritable,
};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stamp {
    device: u64,
    inode: u64,
    change: Option<(i64, i64)>,
}

impl Stamp {
    pub(crate) fn of(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path).map_err(|e| unwritable(path, e))?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            change: (!meta.is_dir()).then(|| (meta.ctime(), meta.ctime_nsec())),
        })
    }

    pub(crate) fn matches(&self, path: &Path) -> bool {
        Self::of(path).is_ok_and(|found| found == *self)
    }

    // Btrfs can assign the same subvolume a different device number at boot.
    pub(crate) fn matches_after_boot(&self, path: &Path) -> bool {
        self.change.is_some()
            && Self::of(path)
                .is_ok_and(|found| found.inode == self.inode && found.change == self.change)
    }
}

const VERSION: u32 = 1;

// Unversioned receipts from 0.9 have exactly the v1 fields.
const fn legacy_version() -> u32 {
    1
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    #[serde(default = "legacy_version")]
    version: u32,
    mount: PathBuf,
    store: Stamp,
    files: BTreeMap<PathBuf, Stamp>,
}

pub(super) fn directory(user: bool) -> Result<PathBuf> {
    if !user {
        return Ok(PathBuf::from(if cfg!(target_os = "macos") {
            "/var/run/safix-installer"
        } else {
            "/run/safix-installer"
        }));
    }
    #[cfg(target_os = "linux")]
    let runtime = super::runtime_directory()?;
    #[cfg(not(target_os = "linux"))]
    let runtime = super::session_directory()?;
    Ok(Path::new(&runtime).join("safix-installer"))
}

pub(super) fn check_directory(root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root).map_err(|e| unwritable(root, e))?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(layout_error(
            "the safix receipt directory must be private to the installer",
        ));
    }
    Ok(())
}

fn load(path: &Path) -> Result<Receipt> {
    let bytes = fs::read(path).map_err(|e| unwritable(path, e))?;
    decode(&bytes)
}

fn decode(bytes: &[u8]) -> Result<Receipt> {
    let unsupported = || crate::Error::RecordUnsupported {
        kind: "installation receipt",
    };
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|cause| {
        if cause.is_data() {
            return unsupported();
        }
        layout_error("invalid safix installation receipt")
    })?;
    if receipt.version != VERSION {
        return Err(unsupported());
    }
    Ok(receipt)
}

impl Receipt {
    fn include(&mut self, path: &Path) -> Result<()> {
        let stamp = Stamp::of(path)?;
        self.files.insert(path.to_owned(), stamp);
        if path.starts_with(&self.mount) {
            for parent in path.ancestors().skip(1).take_while(|p| *p != self.mount) {
                if self.files.contains_key(parent) {
                    break;
                }
                self.files.insert(parent.to_owned(), Stamp::of(parent)?);
            }
        }
        Ok(())
    }

    fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| layout_error("cannot encode safix installation receipt"))?;
        let next = path.with_extension("new");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(i32::from_ne_bytes(
                rustix::fs::OFlags::NOFOLLOW.bits().to_ne_bytes(),
            ))
            .open(&next)
            .map_err(|e| unwritable(&next, e))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&next, path))
            .map_err(|e| unwritable(path, e))
    }

    fn remove(self, user: bool) -> Result<()> {
        // Children sort after their parent. Never recursively remove an
        // unknown descendant, even inside a generation directory.
        for (path, stamp) in self.files.iter().rev() {
            if !stamp.matches(path) {
                continue;
            }
            if stamp.change.is_some() {
                fs::remove_file(path).map_err(|e| unwritable(path, e))?;
            } else {
                remove_empty(path)?;
            }
        }
        if !self.store.matches(&self.mount) {
            return Ok(());
        }
        if !user {
            let mut remaining =
                fs::read_dir(&self.mount).map_err(|e| unwritable(&self.mount, e))?;
            if remaining.next().is_some() {
                return Err(layout_error(
                    "unrecorded files remain in the safix mount; refusing to unmount it",
                ));
            }
            drop(remaining);
            if !std::process::Command::new("umount")
                .arg(&self.mount)
                .status()
                .map_err(|e| unwritable(&self.mount, e))?
                .success()
            {
                return Err(layout_error("could not unmount the safix store"));
            }
        }
        remove_empty(&self.mount)
    }
}

fn remove_empty(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::DirectoryNotEmpty | ErrorKind::NotFound) => Ok(()),
        Err(e) => Err(unwritable(path, e)),
    }
}

pub(super) fn record<'a>(
    manifest: &Manifest,
    generation: &Path,
    entries: impl Iterator<Item = &'a ManifestSecret>,
) -> Result<()> {
    let root = directory(manifest.user_mode)?;
    if !root.try_exists().map_err(|e| unwritable(&root, e))? {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|e| unwritable(&root, e))?;
    }
    check_directory(&root)?;
    let mount = PathBuf::from(&manifest.secrets_mount_point);
    let name = crate::digest::sha256_hex(mount.as_os_str().as_bytes());
    let path = root.join(name).with_extension("json");
    let mut receipt = if path.try_exists().map_err(|e| unwritable(&path, e))? {
        let mut old = load(&path)?;
        if old.mount != mount || !old.store.matches(&mount) {
            return Err(layout_error(
                "the managed safix mount changed; retire it before replacing it",
            ));
        }
        old.files.retain(|path, stamp| stamp.matches(path));
        old
    } else {
        Receipt {
            version: VERSION,
            store: Stamp::of(&mount)?,
            mount: mount.clone(),
            files: BTreeMap::new(),
        }
    };
    receipt.include(generation)?;
    receipt.include(&mount.join("age-keys.txt"))?;
    receipt.include(&mount.join(COPY_RECORD))?;
    let link = Path::new(&manifest.symlink_path);
    receipt.include(link)?;
    for entry in entries {
        receipt.include(&generation.join(&entry.name))?;
        let external = Path::new(&entry.path);
        if entry.delivery == Delivery::Copy || external != link.join(&entry.name) {
            receipt.include(external)?;
        }
    }
    let copies = mount.join(COPY_DIRECTORY);
    if copies.is_dir() {
        receipt.include(&copies)?;
    }
    receipt.save(&path)
}

/// Remove the files recorded by managed installations in this scope.
///
/// # Errors
///
/// A receipt is unreadable or a recorded file or mount could not be retired.
pub fn retire(user: bool) -> Result<()> {
    let root = directory(user)?;
    if !root.try_exists().map_err(|e| unwritable(&root, e))? {
        return Ok(());
    }
    check_directory(&root)?;
    let mut receipts = Vec::new();
    for entry in fs::read_dir(&root).map_err(|e| unwritable(&root, e))? {
        let path = entry.map_err(|e| unwritable(&root, e))?.path();
        if path.extension().is_some_and(|suffix| suffix == "json") {
            receipts.push((load(&path)?, path));
        }
    }
    for (receipt, path) in receipts {
        receipt.remove(user)?;
        let status = path.with_extension("status");
        if status.try_exists().map_err(|e| unwritable(&status, e))? {
            fs::remove_file(&status).map_err(|e| unwritable(&status, e))?;
        }
        fs::remove_file(&path).map_err(|e| unwritable(&path, e))?;
    }
    for name in ["latest.attempt", "latest.pending"] {
        let file = root.join(name);
        if file.try_exists().map_err(|e| unwritable(&file, e))? {
            fs::remove_file(&file).map_err(|e| unwritable(&file, e))?;
        }
    }
    remove_empty(&root)
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn retirement_accepts_legacy_receipts_and_refuses_future_ones() {
        let old = br#"{"mount":"/run/example","store":{"device":1,"inode":2},"files":{}}"#;
        let receipt = decode(old).expect("unversioned 0.9 receipt");
        let mut written = serde_json::to_value(receipt).expect("receipt");
        assert_eq!(written.get("version"), Some(&serde_json::json!(1)));
        let object = written.as_object_mut().expect("receipt object");
        for field in ["future", "version"] {
            object.insert(field.into(), serde_json::json!(99));
            assert!(matches!(
                decode(&serde_json::to_vec(object).expect("receipt")),
                Err(crate::Error::RecordUnsupported { .. })
            ));
            object.remove(field);
        }
    }
}
