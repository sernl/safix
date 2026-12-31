//! A vault hashes each logical name in its own namespace, relative to its storage root.
use super::expand::Registry;
use super::resolve::{Refuse, Resolved, entry_key};
use crate::Result;
use serde_json::{Map, Value, json};

impl Registry {
    fn opaque(&self, tag: &str, path: &str) -> String {
        let root = match tag {
            "public" => &self.storage.plaintext_outputs,
            "key" | "secrets" => &self.storage.encrypted,
            _ => &self.storage.generator_records,
        };
        let relative = &path[root.len() + 1..];
        let key = &self
            .fleet
            .vault
            .as_ref()
            .expect("vault names need a vault")
            .naming_key;
        crate::digest::sha256_hex(format!("{key}|{tag}|{relative}").as_bytes())
    }
    pub(super) fn document(&self, file: &str, format: &str) -> String {
        if self.fleet.vault.is_none() {
            return file.to_owned();
        }
        format!("secrets/{}.{format}", self.opaque("secrets", file))
    }
    pub(super) fn field(&self, file: &str, key: &str) -> String {
        if self.fleet.vault.is_none() || key.is_empty() {
            return key.to_owned();
        }
        self.opaque("key", &format!("{file}#{key}"))
    }
    pub(super) fn remap(&self, p: &mut Value) {
        if self.fleet.vault.is_none() {
            return;
        }
        let file = p["file"].take();
        let logical = file.as_str().expect("document path");
        let key = p["key"].take();
        p["key"] = json!(self.field(logical, key.as_str().expect("document key")));
        p["file"] = json!(self.document(logical, p["format"].as_str().expect("entry format")));
        p["logicalKey"] = key;
        p["logicalFile"] = file;
        for (source, target, tag, bucket) in [
            ("public", "logicalPublic", "public", "public"),
            ("definitionRecord", "logicalRecord", "state", "state"),
            ("stampRecord", "logicalStamp", "stamps", "state"),
            ("audienceRecord", "logicalAudience", "audience", "state"),
        ] {
            let value = p[source].take();
            if let Some(path) = value.as_str() {
                p[source] = json!(format!("{bucket}/{}", self.opaque(tag, path)));
                p[target] = value;
            }
        }
    }
    pub(super) fn validate_vault(&self, refuse: &Refuse<'_>) -> Result<()> {
        if let Some(vault) = &self.fleet.vault {
            if vault.naming_key.len() < 64
                || !vault
                    .naming_key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return Err(refuse.at(
                    "[vault]",
                    "naming_key must contain at least 64 lowercase hex characters",
                ));
            }
            if vault.root.as_deref().is_some_and(|r| !relative_path(r)) {
                return Err(refuse.at("[vault]", "root must be relative to the repository"));
            }
        }
        Ok(())
    }
}
fn relative_path(path: &str) -> bool {
    path.split('/').all(|p| !matches!(p, "" | "." | ".."))
}
impl Resolved<'_> {
    pub(super) fn validate_extra(&self, refuse: &Refuse<'_>) -> Result<()> {
        for file in self.registry.fleet.extra_governed_files.iter().flatten() {
            if !relative_path(file)
                || !self.audiences.values().any(|row| {
                    if self.registry.fleet.vault.is_some() {
                        file == &self.registry.document(&row.file, &row.format)
                    } else if row.legacy {
                        super::resolve::dir_of(file) == row.dir && file.ends_with(".yaml")
                    } else {
                        file == &row.file
                    }
                })
            {
                return Err(refuse.at(
                    "the top level",
                    "extra_governed_files must be relative paths covered by a rule",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn documents(&self, logical: Map<String, Value>) -> Value {
        let registry = self.registry;
        if registry.fleet.vault.is_none() {
            return Value::Object(logical);
        }
        let shared: Vec<_> = registry
            .catalogue
            .iter()
            .filter(|(_, e)| e.shared)
            .map(|(n, e)| entry_key(e, n))
            .filter(|k| !k.is_empty())
            .collect();
        Value::Object(
            logical
                .into_iter()
                .map(|(file, mut row)| {
                    let mut keys = Map::new();
                    if row["legacy"] == true {
                        for key in &shared {
                            keys.insert(key.clone(), json!(registry.field(&file, key)));
                        }
                    }
                    row["legacy"] = Value::Bool(false);
                    row["dir"] = json!("secrets");
                    row["sharedKeys"] = Value::Object(keys);
                    (
                        registry.document(&file, row["format"].as_str().expect("document format")),
                        row,
                    )
                })
                .collect(),
        )
    }
}
