//! Only ciphertext crosses the filesystem boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use super::{Result, fail};
use crate::ciphertext::{self, Format, Identities, Source};
use crate::secret::Secret;
use crate::sops::document;

pub(super) type Entries = BTreeMap<String, Secret>;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Layout {
    pub format: Format,
    pub keys: BTreeSet<String>,
}

struct Private(Value);

impl Drop for Private {
    fn drop(&mut self) {
        ciphertext::wipe_json(&mut self.0);
    }
}

pub(super) fn recipients(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path).map_err(|_| fail("Cannot read encrypted stage."))?;
    let keys = document::recipients_of(&text).map_err(|_| fail("Unreadable stage recipients."))?;
    if keys.is_empty() || keys.iter().any(|key| key.starts_with('<')) {
        return Err(fail("Missing, grouped or unsupported stage recipients."));
    }
    Ok(keys)
}

impl Layout {
    fn source(&self, path: &Path) -> Source {
        Source {
            path: path.to_path_buf(),
            key: String::new(),
            format: self.format,
        }
    }

    pub fn open(&self, path: &Path, ids: &Identities) -> Result<Entries> {
        let source = self.source(path);
        if self.keys.contains("") {
            if self.keys.len() != 1 {
                return Err(fail("A whole-file entry overlaps another placement."));
            }
            return Ok(BTreeMap::from([(
                String::new(),
                ciphertext::read(&source, ids)?,
            )]));
        }
        let bytes = ciphertext::read_document_json(&source, ids)?;
        let document = Private(
            serde_json::from_slice(bytes.expose())
                .map_err(|_| fail("Cannot decode decrypted document."))?,
        );
        let mut entries = Entries::new();
        collect(&document.0, "", &mut entries)?;
        Ok(entries)
    }

    pub fn seal(
        &self,
        path: &Path,
        entries: &Entries,
        audience: &[String],
        ids: &Identities,
    ) -> Result<()> {
        let source = self.source(path);
        let writing = super::Scratch::writing()?;
        if let Some(whole) = entries.get("") {
            ciphertext::write(&source, whole, audience, ids)?;
        } else {
            let mut document = Private(Value::Object(serde_json::Map::new()));
            for (key, value) in entries {
                let mut bytes = zeroize::Zeroizing::new(Vec::new());
                value
                    .write_storage_json_to(&mut *bytes)
                    .map_err(|_| fail("Cannot encode value."))?;
                let mut encoded = Private(
                    serde_json::from_slice(&bytes)
                        .map_err(|_| fail("Cannot encode stored value."))?,
                );
                ciphertext::insert_value(
                    &mut document.0,
                    &key.split('/').collect::<Vec<_>>(),
                    &mut encoded.0,
                )
                .map_err(|()| fail("Overlapping document keys."))?;
            }
            ciphertext::write_json_document(&source, &document.0, audience, ids)?;
        }
        drop(writing);
        if self.format != Format::Age && !document::drift(&recipients(path)?, audience).is_empty() {
            return Err(fail("Merged document has unexpected recipients."));
        }
        let verified = self.open(path, ids)?;
        if entries.len() != verified.len()
            || entries
                .iter()
                .any(|(key, value)| verified.get(key).is_none_or(|actual| !actual.equals(value)))
        {
            return Err(fail("Merged document did not preserve the chosen entries."));
        }
        Ok(())
    }
}

fn collect(node: &Value, prefix: &str, entries: &mut Entries) -> Result<()> {
    if !prefix.is_empty()
        && let Ok(value) = Secret::from_storage_json(node)
    {
        entries.insert(prefix.to_owned(), value);
        return Ok(());
    }
    let fields = node
        .as_object()
        .ok_or_else(|| fail("Unsupported stored entry."))?;
    for (part, child) in fields {
        // YAML creation can seed an empty literal key before setting the nested path.
        if prefix.is_empty()
            && part.contains('/')
            && child.as_str() == Some("")
            && part.split('/').try_fold(node, |n, k| n.get(k)).is_some()
        {
            continue;
        }
        if part.is_empty() || part.contains('/') {
            return Err(fail("Cannot distinguish a literal key from a nested path."));
        }
        let key = if prefix.is_empty() {
            part.clone()
        } else {
            format!("{prefix}/{part}")
        };
        collect(child, &key, entries)?;
    }
    Ok(())
}
