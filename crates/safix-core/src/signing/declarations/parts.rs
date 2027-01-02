//! The effective rules, not the text that declared them. Both resolvers produce these inputs.
use super::{BTreeMap, BTreeSet, Result, Value, Workspace, malformed};
use crate::{bridge::Target, declaration_file::names, nix::Attribute};
use serde_json::json;

pub(super) type Parts = BTreeMap<String, Value>;

fn segment(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

#[derive(Default)]
pub(crate) struct Selection {
    exact: BTreeSet<String>,
    prefixes: Vec<String>,
}

impl Selection {
    pub(crate) fn prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefixes: vec![prefix.into()],
            ..Self::default()
        }
    }

    pub(crate) fn one(key: &str) -> Self {
        Self {
            exact: BTreeSet::from([key.to_owned()]),
            ..Self::default()
        }
    }

    pub(crate) fn generators(user: &str, order: &[String]) -> Self {
        Self {
            exact: order
                .iter()
                .map(|name| key("generator", user, name))
                .collect(),
            ..Self::default()
        }
    }

    pub(crate) fn rotation(only: Option<&str>, runs: &[crate::rotate::Run]) -> Self {
        let mut rules = Self::prefix(only.map_or_else(
            || "rotation/".to_owned(),
            |user| format!("rotation/{}/", segment(user)),
        ));
        for run in runs {
            rules.exact.extend(
                run.order
                    .iter()
                    .map(|name| key("generator", &run.user, name)),
            );
        }
        rules
    }

    pub(crate) fn delivery(
        profile: &str,
        user: &str,
        names: &BTreeSet<String>,
        selection: &crate::deliver::Selection,
    ) -> Self {
        let mut wanted = Self::default();
        if let crate::deliver::Selection::Scope(name) = selection {
            wanted.exact.insert(format!("scope/{}", segment(name)));
        }
        if matches!(selection, crate::deliver::Selection::All) {
            wanted
                .prefixes
                .push(format!("delivery/{}/", segment(profile)));
        }
        for name in names {
            wanted.exact.insert(key("delivery", profile, name));
            let placement = names::placement_name(name, profile);
            for placed in [name, &placement] {
                wanted.exact.insert(key("fallback", user, placed));
                wanted.exact.insert(key("prompt", user, placed));
            }
        }
        wanted
    }

    pub(crate) fn store(target: Option<Target>, only: &[String]) -> Self {
        let Some(target) = target else {
            return Self::prefix("mapping/");
        };
        Self::mappings(
            match target {
                Target::Clan => "clan",
                Target::Keepassxc => "keepassxc",
                Target::Pass => "pass",
                Target::Bitwarden => "bitwarden",
                Target::OnePassword => "1password",
                Target::Store(store) => store.word(),
            },
            only,
        )
    }

    pub(crate) fn mappings(target: &str, only: &[String]) -> Self {
        if only.is_empty() {
            return Self::prefix(format!("mapping/{}/", segment(target)));
        }
        Self {
            exact: only.iter().map(|id| key("mapping", target, id)).collect(),
            ..Self::default()
        }
    }

    pub(super) fn includes(&self, path: &str) -> bool {
        self.exact.contains(path) || self.prefixes.iter().any(|prefix| path.starts_with(prefix))
    }

    fn under(&self, prefix: &str) -> bool {
        self.prefixes
            .iter()
            .any(|p| p.starts_with(prefix) || prefix.starts_with(p))
            || self.exact.iter().any(|p| p.starts_with(prefix))
    }

    pub(super) fn project(&self, ws: &Workspace) -> Result<Parts> {
        let mut parts = Parts::new();
        for (name, attr) in [
            ("hook/enroll", Attribute::EnrollHook),
            ("hook/onboarding", Attribute::OnboardingHook),
            ("policy/requireReason", Attribute::RequireReason),
            ("policy/agePlugins", Attribute::AgePlugins),
        ] {
            if self.includes(name) {
                let value = ws.signed_input(attr)?;
                if !value.is_null() && value != "" {
                    parts.insert(name.to_owned(), value.clone());
                }
            }
        }
        if self.includes("policy/vault") && ws.root() != ws.vault_root() {
            let routing = if ws.resolved_without_nix() {
                json!({"root": ws.portable_vault(), "namingDigest": ws.projection()?.vault_naming_digest})
            } else {
                json!({"external": true})
            };
            parts.insert("policy/vault".to_owned(), routing);
        }
        if self.under("deploy/") {
            for (name, machine) in &ws.subjects()?.machines {
                let path = format!("deploy/{}", segment(name));
                if self.includes(&path)
                    && let Some(address) = &machine.deploy_to
                {
                    parts.insert(
                        path,
                        json!({
                            "deployTo": address, "tags": machine.tags, "pending": machine.pending
                        }),
                    );
                }
            }
        }
        if self.under("delivery/") || self.under("scope/") {
            self.delivery_rules(ws.signed_input(Attribute::Contract)?, &mut parts)?;
        }
        if ["generator/", "fallback/", "prompt/", "rotation/"]
            .iter()
            .any(|p| self.under(p))
        {
            self.placements(ws.signed_input(Attribute::Placements)?, &mut parts)?;
        }
        if self.under("mapping/") {
            self.stores(ws, &mut parts)?;
        }
        Ok(parts)
    }

    fn delivery_rules(&self, contract: &Value, parts: &mut Parts) -> Result<()> {
        for (profile, entries) in object(&contract["profiles"])? {
            for (name, entry) in object(entries)? {
                let path = key("delivery", profile, name);
                if !self.includes(&path) {
                    continue;
                }
                let mut fields = object(entry)?.clone();
                fields.retain(|field, value| {
                    !value.is_null()
                        && match field.as_str() {
                            "description" | "generate" | "holders" => false,
                            "variable" => value != &name.to_ascii_uppercase().replace('-', "_"),
                            "placement" => value != &names::placement_name(name, profile),
                            "asPath" => value != false,
                            "required" | "stored" => value != true,
                            "presence" => value != &json!({"atLeastOne": [], "exactlyOne": []}),
                            _ => true,
                        }
                });
                if !fields.is_empty() {
                    parts.insert(path, Value::Object(fields));
                }
            }
        }
        for (name, entries) in object(&contract["scopes"])? {
            let path = format!("scope/{}", segment(name));
            if self.includes(&path) {
                let redact = contract["redactedScopes"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|n| n == name));
                parts.insert(path, json!({"entries": entries, "redact": redact}));
            }
        }
        Ok(())
    }

    fn placements(&self, placements: &Value, parts: &mut Parts) -> Result<()> {
        for (user, entries) in object(placements)? {
            for (name, entry) in object(entries)? {
                for field in ["rotation", "fallback", "generator"] {
                    let path = key(field, user, name);
                    let value = &entry[field];
                    let expiry = (field == "rotation")
                        .then(|| entry.get("expires"))
                        .flatten();
                    if !self.includes(&path)
                        || (value.is_null() && expiry.is_none())
                        || value.as_array().is_some_and(Vec::is_empty)
                    {
                        continue;
                    }
                    let mut value = value.clone();
                    if let Some(date) = expiry {
                        if value.is_null() {
                            value = json!({});
                        }
                        value
                            .as_object_mut()
                            .ok_or_else(malformed)?
                            .insert("expires".to_owned(), date.clone());
                    }
                    if field == "generator" {
                        value
                            .as_object_mut()
                            .ok_or_else(malformed)?
                            .remove("description");
                    }
                    parts.insert(path, value);
                }
                let path = key("prompt", user, name);
                if self.includes(&path)
                    && let Some(prompt) = entry
                        .get("generator")
                        .and_then(|g| g.get("prompts"))
                        .and_then(|p| p.get(name))
                    && prompt["persist"] == true
                {
                    parts.insert(path, prompt.clone());
                }
            }
        }
        Ok(())
    }

    fn stores(&self, ws: &Workspace, parts: &mut Parts) -> Result<()> {
        for (name, attr) in [
            ("clan", Attribute::Bridge),
            ("pass", Attribute::Pass),
            ("keepassxc", Attribute::Keepassxc),
            ("bitwarden", Attribute::Bitwarden),
            ("1password", Attribute::OnePassword),
        ] {
            if self.under(&format!("mapping/{name}/")) {
                self.store_rules(name, ws.signed_input(attr)?, parts)?;
            }
        }
        if crate::target_report::StoreTarget::ALL
            .iter()
            .any(|s| self.under(&format!("mapping/{}/", s.word())))
        {
            for (name, store) in object(ws.signed_input(Attribute::Stores)?)? {
                self.store_rules(name, store, parts)?;
            }
        }
        Ok(())
    }

    fn store_rules(&self, name: &str, store: &Value, parts: &mut Parts) -> Result<()> {
        let Some(mappings) = store["mappings"].as_array() else {
            return Ok(());
        };
        for mapping in mappings {
            let id = mapping["id"].as_str().ok_or_else(malformed)?;
            let path = key("mapping", name, id);
            if self.includes(&path) {
                let settings = if let Some(settings) = store.get("settings") {
                    settings.clone()
                } else {
                    Value::Object(
                        object(store)?
                            .iter()
                            .filter(|(k, _)| *k != "mappings")
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    )
                };
                let value = json!({"settings":settings, "mapping":mapping});
                if parts.insert(path, value).is_some() {
                    return Err(malformed());
                }
            }
        }
        Ok(())
    }
}

fn object(value: &Value) -> Result<&serde_json::Map<String, Value>> {
    value.as_object().ok_or_else(malformed)
}

fn key(kind: &str, first: &str, second: &str) -> String {
    format!("{kind}/{}/{}", segment(first), segment(second))
}
