//! A vault hashes each logical name in its own namespace, relative to its storage root.
use super::expand::Registry;
use super::resolve::{Refuse, Resolved, entry_key};
use crate::Result;
use serde_json::{Map, Value, json};

impl Registry {
    fn opaque(&self, key: &str, tag: &str, path: &str) -> String {
        let root = match tag {
            "public" => &self.storage.plaintext_outputs,
            "key" | "secrets" => &self.storage.encrypted,
            _ => &self.storage.generator_records,
        };
        let relative = path.split_at(root.len()).1.trim_start_matches('/');
        crate::digest::sha256_hex(format!("{key}|{tag}|{relative}").as_bytes())
    }
    pub(super) fn document(&self, file: &str, format: &str) -> String {
        self.fleet.vault.as_ref().map_or_else(
            || file.to_owned(),
            |v| {
                format!(
                    "secrets/{}.{format}",
                    self.opaque(&v.naming_key, "secrets", file)
                )
            },
        )
    }
    pub(super) fn field(&self, file: &str, key: &str) -> String {
        self.fleet
            .vault
            .as_ref()
            .filter(|_| !key.is_empty())
            .map_or_else(
                || key.to_owned(),
                |v| self.opaque(&v.naming_key, "key", &format!("{file}#{key}")),
            )
    }
    pub(super) fn stored_path<'a>(&self, tag: &str, path: &'a str) -> std::borrow::Cow<'a, str> {
        let Some(vault) = &self.fleet.vault else {
            return path.into();
        };
        let bucket = if tag == "public" { "public" } else { "state" };
        format!("{bucket}/{}", self.opaque(&vault.naming_key, tag, path)).into()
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
                        super::resolve::dir_of(file) == row.dir
                            && file.strip_suffix(".yaml").is_some()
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
    pub(super) fn documents(&self) -> Value {
        let registry = self.registry;
        let vault = registry.fleet.vault.is_some();
        let has_pending = registry.fleet.machines.values().any(|m| m.pending);
        let mut shared = std::collections::BTreeSet::new();
        if vault {
            for (owner, person) in &registry.users {
                for name in &person.carries {
                    if registry.is_shared(owner, name)
                        && let Some(entry) = registry.own_entry(owner, name)
                    {
                        let key = entry_key(entry, name);
                        if !key.is_empty() {
                            shared.insert(key);
                        }
                    }
                }
            }
        }
        Value::Object(
            self.audiences
                .iter()
                .map(|(file, row)| {
                    let mut doc = json!({
                        "audience": row.audience,
                        "dir": if vault { "secrets" } else { &row.dir },
                        "format": row.format,
                        "legacy": !vault && row.legacy,
                        "recipients": row.recipients,
                    });
                    if has_pending {
                        let pending: std::collections::BTreeSet<_> = row
                            .audience
                            .iter()
                            .flat_map(|element| registry.fleet.leaves(element))
                            .filter(|name| {
                                registry
                                    .fleet
                                    .machines
                                    .get(*name)
                                    .is_some_and(|m| m.pending)
                            })
                            .collect();
                        if !pending.is_empty()
                            && let Some(fields) = doc.as_object_mut()
                        {
                            fields.insert("pending".to_owned(), json!(pending));
                        }
                    }
                    if vault && let Some(fields) = doc.as_object_mut() {
                        let mut keys = Map::new();
                        if row.legacy {
                            for key in &shared {
                                keys.insert(key.clone(), json!(registry.field(file, key)));
                            }
                        }
                        fields.insert("sharedKeys".to_owned(), Value::Object(keys));
                    }
                    (registry.document(file, &row.format), doc)
                })
                .collect(),
        )
    }
}
