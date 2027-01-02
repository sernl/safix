use super::{Request, invalid};
use crate::declaration_file::{edit, names};
use crate::model::{OptionValue, TypedKind};
use crate::typed::options;
use crate::{Result, Workspace};
use std::collections::BTreeMap;
use std::fmt::Write;
use toml_edit::{InlineTable, Value};

pub(super) struct Entry<'a> {
    request: &'a Request,
    pub name: String,
    pub public: Option<(String, &'static str)>,
    options: BTreeMap<String, OptionValue>,
}

fn option(key: &str, text: &str) -> Result<OptionValue> {
    match key {
        "bits" | "bytes" | "length" | "words" => text
            .parse()
            .map(OptionValue::Int)
            .map_err(|_| invalid(format!("{key} needs an integer"))),
        "hybrid" | "empty_password" => text
            .parse()
            .map(OptionValue::Bool)
            .map_err(|_| invalid(format!("{key} needs true or false"))),
        "capabilities" | "san" | "usages" => Ok(OptionValue::List(
            text.split(',').map(str::to_owned).collect(),
        )),
        _ => Ok(OptionValue::Str(text.to_owned())),
    }
}

pub(super) fn name(key: &str) -> Result<String> {
    names::entry_of(key).ok_or_else(|| {
        invalid("use a declaration name such as API_TOKEN or api_token, never the value")
    })
}

fn existing() -> crate::Error {
    invalid("already declared; use safix set for a supplied value or safix rotate for a generator")
}

impl<'a> Entry<'a> {
    pub(super) fn new(ws: &Workspace, r: &'a Request) -> Result<Self> {
        let mut declared = BTreeMap::new();
        for field in &r.options {
            let (key, text) = field
                .split_once('=')
                .ok_or_else(|| invalid("use --option KEY=VALUE"))?;
            if !names::is_name(key)
                || declared
                    .insert(key.to_owned(), option(key, text)?)
                    .is_some()
            {
                return Err(invalid(
                    "give each generator option once as --option KEY=VALUE",
                ));
            }
        }
        let public = match r.kind {
            None if !declared.is_empty() || r.public.is_some() => {
                return Err(invalid("--option and --public require --type"));
            }
            None => None,
            Some(kind) => {
                options::spec(kind, &declared).map_err(invalid)?;
                match (r.public_role(), &r.public) {
                    (Some(role), Some(key)) => Some((name(key)?, role)),
                    (None, Some(_)) => return Err(invalid("this type has no public output")),
                    _ => None,
                }
            }
        };
        let entry = Self {
            name: name(&r.key)?,
            request: r,
            public,
            options: declared,
        };
        ws.require_user(&r.user)?;
        if !names::is_name(ws.profile()) {
            return Err(invalid("select a declared profile"));
        }
        if ws.profile_selected() {
            ws.require_profile()?;
        }
        for machine in &r.machines {
            if !ws.subjects()?.machines.contains_key(machine) {
                return Err(invalid("--machine must name a declared machine"));
            }
        }
        if entry.public.as_ref().is_some_and(|(p, _)| p == &entry.name) {
            return Err(invalid("the public and secret names must differ"));
        }
        for key in entry.names() {
            let placed = names::placement_name(key, ws.profile());
            if ws
                .placements()?
                .held_by(&r.user)
                .is_some_and(|m| m.contains_key(&placed))
                || ws.contract()?.entry(ws.profile(), key).is_some()
            {
                return Err(existing());
            }
        }
        Ok(entry)
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.public.iter().map(|(key, _)| key.as_str()))
    }

    pub(super) fn toml(&self, original: &str, profile: &str) -> Result<String> {
        let r = self.request;
        let mut table = InlineTable::new();
        table.insert("held_by", Value::from(r.user.as_str()));
        let path = ["profiles", profile];
        let companion;
        let original = if let Some(key) = &r.public {
            companion = edit::insert(original, &path, key, &table.to_string())?;
            companion.as_str()
        } else {
            original
        };
        for (field, value) in [
            ("description", &r.description),
            ("rotation", &r.rotation),
            ("expires", &r.expires),
        ] {
            if let Some(value) = value {
                table.insert(field, Value::from(value.as_str()));
            }
        }
        if !r.readers.is_empty() || !r.machines.is_empty() {
            table.insert("shared_with", strings(r.readers.iter().chain(&r.machines)));
        }
        if let Some(kind) = r.kind {
            table.insert("type", Value::from(kind.as_str()));
            let mut generate = InlineTable::new();
            for (key, value) in &self.options {
                let v = match value {
                    OptionValue::Int(i) => Value::from(*i),
                    OptionValue::Bool(b) => Value::from(*b),
                    OptionValue::Str(s) => Value::from(s.as_str()),
                    OptionValue::List(items) => strings(items.iter()),
                };
                generate.insert(key, v);
            }
            if let Some((key, role)) = &self.public {
                let mut file = InlineTable::new();
                file.insert("output", Value::from(*role));
                file.insert("secret", Value::from(false));
                let mut files = InlineTable::new();
                files.insert(key, Value::from(file));
                generate.insert("files", Value::from(files));
            }
            table.insert(
                "generate",
                if generate.is_empty() {
                    Value::from(true)
                } else {
                    Value::from(generate)
                },
            );
        }
        edit::insert(original, &path, &r.key, &table.to_string())
    }

    pub(super) fn nix(&self) -> Vec<String> {
        let r = self.request;
        let user = quote(&r.user);
        let name = quote(&self.name);
        let mut fields = String::new();
        if let Some(policy) = &r.rotation {
            let _ = write!(fields, "rotation = {}; ", quote(policy));
        }
        if let Some(date) = &r.expires {
            let _ = write!(fields, "expires = {}; ", quote(date));
        }
        if let Some(kind) = r.kind {
            self.generator(&mut fields, kind);
        }
        let mut lines = vec![format!("users.{user}.private.{name} = {{ {fields}}};")];
        if let Some((public, _)) = &self.public {
            lines.push(format!("users.{user}.private.{} = {{ }};", quote(public)));
        }
        for reader in r.readers.iter().chain(&r.machines) {
            lines.push(format!(
                "users.{user}.sharedWith.{}.{name} = {{ }};",
                quote(reader)
            ));
        }
        if let Some(text) = &r.description {
            lines.push(format!(
                "delivery.entries.{name}.description = {};",
                quote(text)
            ));
        }
        lines
    }

    fn generator(&self, fields: &mut String, kind: TypedKind) {
        let _ = write!(fields, "generator.type = \"{}\"; ", kind.as_str());
        for (key, option) in &self.options {
            let value = match option {
                OptionValue::Bool(b) => b.to_string(),
                OptionValue::Int(i) => i.to_string(),
                OptionValue::Str(s) => quote(s),
                OptionValue::List(list) => {
                    let items = list.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ");
                    format!("[ {items} ]")
                }
            };
            let _ = write!(fields, "generator.options.{key} = {value}; ");
        }
        if let Some((key, role)) = &self.public {
            let _ = write!(
                fields,
                "generator.files.{} = {{ output = \"{role}\"; secret = false; }}; ",
                quote(key)
            );
        }
    }
}

fn strings<'a>(items: impl Iterator<Item = &'a String>) -> Value {
    Value::Array(items.map(String::as_str).collect())
}

fn quote(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}
