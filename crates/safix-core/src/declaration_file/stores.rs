//! The sync tables of a declaration file: `[keepassxc]`, `[pass]`,
//! `[bitwarden]`, `[onepassword]` and `[mirrors]`, projected into the records
//! `safix sync` and `safix audit` read.
//!
//! The nix translator in `modules/flake/safix/declaration-file.nix` reads the
//! same tables into `flake.safix`, where the option types, the targets' rules
//! and `mirrors.nix` give the reference answer; this is the same answer without
//! nix, held to it by `checks.safix-declaration-file-agreement`. A mapping or
//! a mirror expansion that a target's rules refuse is refused here with
//! `safix::declaration_invalid`, because a declaration file has no flake check
//! to report it later.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::merge::Declarations;
use super::names;
use crate::bridge::RESERVED_MAPPING_WORDS;
use crate::{Error, Result};

/// The tables this module reads, as they sit at the top level of a file.
pub(crate) const TABLES: [&str; 5] = ["keepassxc", "pass", "bitwarden", "onepassword", "mirrors"];

/// The suffix the companion of a two-way mapping's entry carries, on the two
/// targets that keep the memory in a companion entry.
const STATE_SUFFIX: &str = ".safix-sync-state";

/// How a target carries one field, as `modules/flake/safix/fields.nix`'s
/// `channels` table says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Channel {
    Argv,
    Stdin,
    Unsupported,
}

/// One store target as a declaration file declares it.
struct Target {
    /// The table's name, which is the target's attribute.
    table: &'static str,
    /// The word its modes are spelled with.
    word: &'static str,
    /// The attribute a mapping's far side is declared under.
    side: &'static str,
    /// The far side's address fields beside `fields`, each required unless
    /// listed in `optional`.
    address: &'static [&'static str],
    optional: &'static [&'static str],
    /// Whether the memory is a companion entry, whose suffix is reserved.
    companion: bool,
    /// username, url, notes, tags.
    channels: [Channel; 4],
}

const TARGETS: [Target; 4] = [
    Target {
        table: "keepassxc",
        word: "keepassxc",
        side: "kdbx",
        address: &["path"],
        optional: &[],
        companion: true,
        channels: [
            Channel::Argv,
            Channel::Argv,
            Channel::Argv,
            Channel::Unsupported,
        ],
    },
    Target {
        table: "pass",
        word: "pass",
        side: "pass",
        address: &["path"],
        optional: &[],
        companion: true,
        channels: [Channel::Stdin; 4],
    },
    Target {
        table: "bitwarden",
        word: "bitwarden",
        side: "bitwarden",
        address: &["folder", "item"],
        optional: &["folder"],
        companion: false,
        channels: [
            Channel::Stdin,
            Channel::Stdin,
            Channel::Stdin,
            Channel::Unsupported,
        ],
    },
    Target {
        table: "onepassword",
        word: "1password",
        side: "onepassword",
        address: &["vault", "item"],
        optional: &[],
        companion: false,
        channels: [Channel::Stdin; 4],
    },
];

const FIELD_NAMES: [&str; 4] = ["username", "url", "notes", "tags"];

/// One later file's sync tables over an earlier one's: a scalar of a target's
/// table and a mapping are replaced by name, and a mirror is replaced whole.
pub(crate) fn overlay(base: &mut BTreeMap<String, Value>, own: BTreeMap<String, Value>) {
    for (table, value) in own {
        let Value::Object(own) = value else {
            base.insert(table, value);
            continue;
        };
        let merged = base
            .entry(table.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(merged) = merged else {
            continue;
        };
        for (key, value) in own {
            match (key.as_str(), merged.get_mut(&key), value) {
                ("mappings", Some(Value::Object(held)), Value::Object(added))
                    if table != "mirrors" =>
                {
                    held.extend(added);
                }
                (_, _, value) => {
                    merged.insert(key, value);
                }
            }
        }
    }
}

/// Reads one target's or the mirrors' tables against the placements the
/// declarations resolve to.
struct Reader<'a> {
    file: &'a str,
    placements: &'a Map<String, Value>,
    declarations: &'a Declarations,
}

impl Reader<'_> {
    fn invalid(&self, table: &str, rule: impl Into<String>) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: table.to_owned(),
            rule: rule.into(),
        }
    }

    fn object<'v>(&self, value: &'v Value, at: &str) -> Result<&'v Map<String, Value>> {
        value
            .as_object()
            .ok_or_else(|| self.invalid(at, "is not a table"))
    }

    fn known(&self, table: &Map<String, Value>, at: &str, known: &[&str]) -> Result<()> {
        match table.keys().find(|key| !known.contains(&key.as_str())) {
            Some(key) => Err(self.invalid(at, format!("`{key}` is not a field safix reads here"))),
            None => Ok(()),
        }
    }

    fn string(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<Option<String>> {
        match table.get(field) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(self.invalid(at, format!("`{field}` is not a string"))),
        }
    }

    fn required(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<String> {
        self.string(table, at, field)?
            .ok_or_else(|| self.invalid(at, format!("`{field}` is missing")))
    }

    fn strings(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<Vec<String>> {
        let not = || self.invalid(at, format!("`{field}` is not an array of strings"));
        match table.get(field) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned).ok_or_else(not))
                .collect(),
            Some(_) => Err(not()),
        }
    }

    /// A field's value: a string, or `{ entry = "<name>" }`.
    fn field_value(&self, value: &Value, at: &str, field: &str) -> Result<Value> {
        match value {
            Value::String(_) => Ok(value.clone()),
            Value::Object(table)
                if table.len() == 1 && table.get("entry").is_some_and(Value::is_string) =>
            {
                Ok(value.clone())
            }
            _ => Err(self.invalid(
                at,
                format!("`{field}` is neither a string nor {{ entry = \"<name>\" }}"),
            )),
        }
    }

    fn fields(&self, value: Option<&Value>, at: &str) -> Result<Value> {
        let empty = Map::new();
        let table = match value {
            None => &empty,
            Some(value) => self.object(value, at)?,
        };
        self.known(table, at, &FIELD_NAMES)?;
        let one = |field: &str| -> Result<Value> {
            table
                .get(field)
                .map_or(Ok(Value::Null), |value| self.field_value(value, at, field))
        };
        let tags = match table.get("tags") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| self.field_value(item, at, "tags"))
                .collect::<Result<_>>()?,
            Some(_) => return Err(self.invalid(at, "`tags` is not an array")),
        };
        Ok(json!({
            "username": one("username")?,
            "url": one("url")?,
            "notes": one("notes")?,
            "tags": tags,
        }))
    }

    /// One mapping, in the shape the nix projection gives it.
    fn mapping(&self, target: &Target, id: &str, value: &Value, at: &str) -> Result<Value> {
        let table = self.object(value, at)?;
        self.known(table, at, &["mode", "safix", target.side])?;
        let mode = self.required(table, at, "mode")?;
        let modes = modes(target);
        if !modes.contains(&mode) {
            return Err(self.invalid(at, format!("`mode` is not one of {}", modes.join(", "))));
        }
        let safix_at = format!("{at}.safix");
        let safix = self.object(
            table
                .get("safix")
                .ok_or_else(|| self.invalid(at, "`safix` is missing"))?,
            &safix_at,
        )?;
        self.known(safix, &safix_at, &["user", "name"])?;
        let user = self.required(safix, &safix_at, "user")?;
        let name = self.required(safix, &safix_at, "name")?;
        let side_at = format!("{at}.{}", target.side);
        let side = self.object(
            table
                .get(target.side)
                .ok_or_else(|| self.invalid(at, format!("`{}` is missing", target.side)))?,
            &side_at,
        )?;
        let mut known: Vec<&str> = target.address.to_vec();
        known.push("fields");
        self.known(side, &side_at, &known)?;
        let mut far = Map::new();
        for field in target.address {
            let value = if target.optional.contains(field) {
                self.string(side, &side_at, field)?
                    .map_or(Value::Null, Value::String)
            } else {
                Value::String(self.required(side, &side_at, field)?)
            };
            far.insert((*field).to_owned(), value);
        }
        far.insert(
            "fields".to_owned(),
            self.fields(side.get("fields"), &format!("{side_at}.fields"))?,
        );
        Ok(json!({
            "id": id,
            "mode": mode,
            "safix": { "user": user, "name": name },
            target.side: Value::Object(far),
        }))
    }

    /// The names one user holds, sorted.
    fn held(&self, user: &str) -> Vec<String> {
        self.placements
            .get(user)
            .and_then(Value::as_object)
            .map(|held| held.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The placements the named scopes list, each as its holder and its name.
    /// A declaration the store holds nothing for is placed nowhere, so a scope
    /// listing one adds nothing.
    fn scoped(&self, scopes: &[String]) -> BTreeSet<(String, String)> {
        let mut held = BTreeSet::new();
        for entry in scopes
            .iter()
            .filter_map(|scope| self.declarations.scopes.get(scope))
            .flatten()
        {
            for (profile, entries) in &self.declarations.profiles {
                let Some(storing) = entries.get(entry).and_then(|one| one.storing.as_ref()) else {
                    continue;
                };
                let placement = names::placement_name(entry, profile);
                held.extend(
                    storing
                        .custody
                        .holders()
                        .into_iter()
                        .map(|user| (user, placement.clone())),
                );
            }
        }
        held
    }

    /// The messages a target's rules give for its mappings, the way the
    /// target's nix module words them.
    fn rules(&self, target: &Target, group: &str, mappings: &[Value]) -> Vec<String> {
        let at = |id: &str| format!("flake.safix.{}.mappings.{id}", target.table);
        let mut messages = Vec::new();
        let text = |m: &Value, pointer: &str| {
            m.pointer(pointer)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let mut sound = Vec::new();
        for m in mappings {
            let (id, user, name) = (
                text(m, "/id"),
                text(m, "/safix/user"),
                text(m, "/safix/name"),
            );
            match self.placements.get(&user).and_then(Value::as_object) {
                None => messages.push(format!(
                    "{} names the user '{user}', which flake.safix.users does not declare",
                    at(&id)
                )),
                Some(held) if !held.contains_key(&name) => messages.push(format!(
                    "{} names the secret '{name}', which flake.safix.users.{user} does not hold",
                    at(&id)
                )),
                Some(held) => sound.push((m, held.get(&name))),
            }
        }
        for (m, placement) in &sound {
            let mode = text(m, "/mode");
            let pulls = mode == format!("{}-to-safix", target.word) || mode == "two-way";
            let generated = placement
                .and_then(|p| p.get("generator"))
                .is_some_and(|g| !g.is_null());
            if pulls && generated {
                messages.push(format!(
                    "{} is {mode} into flake.safix.users.{}.{}, which a generator also produces — two producers for one value, and the winner is whichever ran last",
                    at(&text(m, "/id")),
                    text(m, "/safix/user"),
                    text(m, "/safix/name"),
                ));
            }
        }
        let mut by_address: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for m in mappings {
            by_address
                .entry(address(target, group, m))
                .or_default()
                .push(text(m, "/id"));
        }
        for (entry, ids) in &by_address {
            if ids.len() > 1 {
                messages.push(format!(
                    "flake.safix.{}.mappings {} both name the entry {entry}",
                    target.table,
                    ids.join(" and ")
                ));
            }
        }
        for m in mappings {
            let id = text(m, "/id");
            if target.companion
                && text(m, &format!("/{}/path", target.side)).ends_with(STATE_SUFFIX)
            {
                messages.push(format!(
                    "{} names the entry {}, and '{STATE_SUFFIX}' is the suffix safix reserves for the entry a two-way mapping records its last agreement in",
                    at(&id),
                    address(target, group, m)
                ));
            }
            if RESERVED_MAPPING_WORDS.contains(&id.as_str()) {
                messages.push(format!(
                    "{} is named '{id}', which sync and audit read as a target keyword rather than a mapping name",
                    at(&id)
                ));
            }
            for (field, channel) in FIELD_NAMES.iter().zip(target.channels) {
                let declared = m
                    .pointer(&format!("/{}/fields/{field}", target.side))
                    .filter(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
                let Some(declared) = declared else {
                    continue;
                };
                if channel == Channel::Unsupported {
                    messages.push(format!(
                        "{} declares the field '{field}', which the {} target cannot carry",
                        at(&id),
                        target.word
                    ));
                } else if channel == Channel::Argv && declared.get("entry").is_some() {
                    messages.push(format!(
                        "{} sources the field '{field}' from another entry, and {} carries that field in an argument vector, where a secret value may not travel",
                        at(&id),
                        target.word
                    ));
                }
            }
        }
        messages
    }
}

fn modes(target: &Target) -> Vec<String> {
    vec![
        format!("safix-to-{}", target.word),
        format!("{}-to-safix", target.word),
        "two-way".to_owned(),
        "backup".to_owned(),
    ]
}

/// The address one mapping names, as its target's reports name it.
fn address(target: &Target, group: &str, m: &Value) -> String {
    let field = |name: &str| {
        m.pointer(&format!("/{}/{name}", target.side))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    match target.table {
        "keepassxc" => format!("{group}/{}", field("path")),
        "pass" => field("path"),
        "bitwarden" => match m.pointer("/bitwarden/folder").and_then(Value::as_str) {
            Some(folder) => format!("{folder}/{}", field("item")),
            None => field("item"),
        },
        _ => format!("{}/{}", field("vault"), field("item")),
    }
}

/// A glob over a name: `*` any run of characters, `?` one.
fn glob(pattern: &[char], name: &[char]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some(('*', rest)), _) => {
            glob(rest, name)
                || name
                    .split_first()
                    .is_some_and(|(_, tail)| glob(pattern, tail))
        }
        (Some(('?', rest)), Some((_, tail))) => glob(rest, tail),
        (Some((p, rest)), Some((n, tail))) if p == n => glob(rest, tail),
        _ => false,
    }
}

fn substitute(value: &Value, user: &str, name: &str) -> Value {
    match value {
        Value::String(text) => Value::String(text.replace("{user}", user).replace("{name}", name)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| substitute(v, user, name)).collect())
        }
        Value::Object(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.clone(), substitute(v, user, name)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The four store records, in the shape the nix projection gives them, with
/// every mirror expanded.
///
/// # Errors
///
/// `safix::declaration_invalid` for a malformed table, a mapping or expansion
/// a target's rules refuse, and a mirror naming an undeclared user or scope,
/// covering nobody, or naming no target.
pub(crate) fn project(
    declarations: &Declarations,
    placements: &Value,
) -> Result<BTreeMap<&'static str, Value>> {
    let empty = Map::new();
    let tables = &declarations.stores;
    let reader = Reader {
        file: &declarations.file,
        placements: placements.as_object().unwrap_or(&empty),
        declarations,
    };
    let none = Value::Object(Map::new());

    let mut records = BTreeMap::new();
    let mut hand: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
    let mut groups: BTreeMap<&'static str, String> = BTreeMap::new();
    for target in &TARGETS {
        let at = format!("[{}]", target.table);
        let table = reader.object(tables.get(target.table).unwrap_or(&none), &at)?;
        let scalars: &[&str] = match target.table {
            "keepassxc" => &["database", "group", "key_file", "yubikey"],
            "pass" => &["store"],
            "bitwarden" => &["server"],
            _ => &["account"],
        };
        let mut known = scalars.to_vec();
        known.push("mappings");
        reader.known(table, &at, &known)?;
        let mut mappings = Vec::new();
        if let Some(declared) = table.get("mappings") {
            let declared = reader.object(declared, &format!("{at} mappings"))?;
            for (id, value) in declared {
                mappings.push(reader.mapping(
                    target,
                    id,
                    value,
                    &format!("[{}.mappings.{id}]", target.table),
                )?);
            }
        }
        let record = match target.table {
            "keepassxc" => {
                let group = reader
                    .string(table, &at, "group")?
                    .unwrap_or_else(|| "safix".to_owned());
                groups.insert(target.table, group.clone());
                let yubikey = match table.get("yubikey") {
                    None => Value::Null,
                    Some(value) => {
                        let yat = "[keepassxc.yubikey]";
                        let y = reader.object(value, yat)?;
                        reader.known(y, yat, &["slot", "serial"])?;
                        json!({
                            "slot": reader.required(y, yat, "slot")?,
                            "serial": reader.string(y, yat, "serial")?,
                        })
                    }
                };
                json!({
                    "database": reader.string(table, &at, "database")?,
                    "group": group,
                    "keyFile": reader.string(table, &at, "key_file")?,
                    "yubikey": yubikey,
                })
            }
            "pass" => json!({
                "store": reader.string(table, &at, "store")?.unwrap_or_else(|| "~/.password-store".to_owned()),
            }),
            "bitwarden" => json!({ "server": reader.string(table, &at, "server")? }),
            _ => json!({ "account": reader.string(table, &at, "account")? }),
        };
        let group = groups.get(target.table).cloned().unwrap_or_default();
        if let Some(first) = reader.rules(target, &group, &mappings).into_iter().next() {
            return Err(reader.invalid(&at, first));
        }
        records.insert(target.table, record);
        hand.insert(target.table, mappings);
    }

    let mirrored = expand(
        &reader,
        tables.get("mirrors").unwrap_or(&none),
        &hand,
        &groups,
    )?;
    for target in &TARGETS {
        let mut mappings = hand.remove(target.table).unwrap_or_default();
        mappings.extend(mirrored.get(target.table).cloned().unwrap_or_default());
        if let Some(Value::Object(record)) = records.get_mut(target.table) {
            record.insert("mappings".to_owned(), Value::Array(mappings));
        }
    }
    Ok(records)
}

/// Every mirror's mappings, per target, sorted by id; refused as the nix
/// expansion refuses them.
fn expand(
    reader: &Reader<'_>,
    mirrors: &Value,
    hand: &BTreeMap<&'static str, Vec<Value>>,
    groups: &BTreeMap<&'static str, String>,
) -> Result<BTreeMap<&'static str, Vec<Value>>> {
    let mirrors = reader.object(mirrors, "[mirrors]")?;
    let mut expanded: BTreeMap<&'static str, BTreeMap<String, Value>> = BTreeMap::new();
    let mut known: Vec<&str> = vec!["users", "names", "scopes"];
    known.extend(TARGETS.iter().map(|t| t.table));
    for (mirror, value) in mirrors {
        let at = format!("[mirrors.{mirror}]");
        let table = reader.object(value, &at)?;
        reader.known(table, &at, &known)?;
        let users = reader.strings(table, &at, "users")?;
        let names = match table.get("names") {
            None => vec!["*".to_owned()],
            Some(_) => reader.strings(table, &at, "names")?,
        };
        let where_ = format!("flake.safix.mirrors.{mirror}");
        if let Some(stranger) = users.iter().find(|u| !reader.placements.contains_key(*u)) {
            return Err(reader.invalid(
                &at,
                format!(
                    "{where_}.users names '{stranger}', which flake.safix.users does not declare"
                ),
            ));
        }
        let scopes = match table.get("scopes") {
            None => None,
            Some(_) => Some(reader.strings(table, &at, "scopes")?),
        };
        if let Some(unknown) = scopes
            .iter()
            .flatten()
            .find(|scope| !reader.declarations.scopes.contains_key(*scope))
        {
            return Err(reader.invalid(
                &at,
                format!("{where_}.scopes names '{unknown}', which [scopes] does not declare"),
            ));
        }
        if users.is_empty() {
            return Err(reader.invalid(&at, format!("{where_} covers no user: declare users")));
        }
        if !TARGETS.iter().any(|t| table.contains_key(t.table)) {
            return Err(reader.invalid(
                &at,
                format!("{where_} names no target: declare at least one of bitwarden, keepassxc, onepassword, pass"),
            ));
        }
        let people: BTreeSet<&String> = users.iter().collect();
        let scoped = scopes.map(|scopes| reader.scoped(&scopes));
        let patterns: Vec<Vec<char>> = names.iter().map(|p| p.chars().collect()).collect();
        for target in &TARGETS {
            let Some(leg) = table.get(target.table) else {
                continue;
            };
            let leg_at = format!("[mirrors.{mirror}.{}]", target.table);
            let leg_table = reader.object(leg, &leg_at)?;
            reader.known(leg_table, &leg_at, &["mode", target.side])?;
            for user in &people {
                for name in reader.held(user) {
                    let chars: Vec<char> = name.chars().collect();
                    if !patterns.iter().any(|p| glob(p, &chars)) {
                        continue;
                    }
                    if let Some(scoped) = &scoped
                        && !scoped.contains(&((*user).clone(), name.clone()))
                    {
                        continue;
                    }
                    let id = format!("{mirror}.{user}.{name}");
                    let mut raw = Map::new();
                    raw.insert(
                        "mode".to_owned(),
                        leg_table.get("mode").cloned().unwrap_or(Value::Null),
                    );
                    raw.insert("safix".to_owned(), json!({ "user": user, "name": name }));
                    raw.insert(
                        target.side.to_owned(),
                        substitute(
                            leg_table.get(target.side).unwrap_or(&Value::Null),
                            user,
                            &name,
                        ),
                    );
                    let mapping = reader.mapping(target, &id, &Value::Object(raw), &leg_at)?;
                    expanded
                        .entry(target.table)
                        .or_default()
                        .insert(id, mapping);
                }
            }
        }
    }
    judge_expansion(reader, expanded, hand, groups)
}

/// The expansion, refused where an id collides with a hand-written mapping or
/// where a target's rules over both together name an expanded mapping.
fn judge_expansion(
    reader: &Reader<'_>,
    mut expanded: BTreeMap<&'static str, BTreeMap<String, Value>>,
    hand: &BTreeMap<&'static str, Vec<Value>>,
    groups: &BTreeMap<&'static str, String>,
) -> Result<BTreeMap<&'static str, Vec<Value>>> {
    let mut result = BTreeMap::new();
    for target in &TARGETS {
        let mirrored: Vec<Value> = expanded
            .remove(target.table)
            .map(|m| m.into_values().collect())
            .unwrap_or_default();
        if mirrored.is_empty() {
            continue;
        }
        let own = hand.get(target.table).cloned().unwrap_or_default();
        for m in &mirrored {
            let id = m.get("id").and_then(Value::as_str).unwrap_or("");
            if own
                .iter()
                .any(|h| h.get("id").and_then(Value::as_str) == Some(id))
            {
                return Err(reader.invalid(
                    "[mirrors]",
                    format!(
                        "flake.safix.mirrors.{} expands to the {} mapping '{id}', which flake.safix.{}.mappings already declares",
                        id.split('.').next().unwrap_or(""),
                        target.table,
                        target.table
                    ),
                ));
            }
        }
        let mut together = own;
        together.extend(mirrored.iter().cloned());
        let group = groups.get(target.table).cloned().unwrap_or_default();
        let ids: Vec<&str> = mirrored
            .iter()
            .filter_map(|m| m.get("id").and_then(Value::as_str))
            .collect();
        let refused = reader
            .rules(target, &group, &together)
            .into_iter()
            .find(|message| {
                ids.iter().any(|id| {
                    message.contains(&format!(".{id} ")) || message.contains(&format!(" {id} "))
                })
            });
        if let Some(message) = refused {
            return Err(reader.invalid(
                "[mirrors]",
                format!("an expanded mapping is refused: {message}"),
            ));
        }
        result.insert(target.table, mirrored);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, name: &str) -> bool {
        glob(
            &pattern.chars().collect::<Vec<_>>(),
            &name.chars().collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_glob_matches_the_whole_name() {
        assert!(matches("api-*", "api-key"));
        assert!(matches("api-*", "api-"));
        assert!(!matches("api-*", "xapi-key"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("a.c", "abc"));
        assert!(matches("*", ""));
    }

    fn scoped_mirror(mirror: &str) -> Result<Vec<String>> {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
             [users.alice]\nrecipient = \"age1alice\"\n\
             [users.bob]\nrecipient = \"age1bob\"\n\
             [profiles.default]\n\
             host = {{ held_by = \"alice\" }}\n\
             token = {{ held_by = \"alice\" }}\n\
             foreign = {{ held_by = \"bob\" }}\n\
             outside = {{ held_by = \"alice\" }}\n\
             url = {{ composed = \"https://${{HOST}}\" }}\n\
             [scopes.deploy]\nsecrets = [\"host\", \"token\", \"foreign\", \"url\"]\n\
             [mirrors.m]\nusers = [\"alice\"]\n{mirror}\n\
             pass = {{ mode = \"backup\", pass = {{ path = \"{{user}}/{{name}}\" }} }}\n"
        );
        let file = super::super::parse::parse_named(&text, "safix.toml")?;
        let declarations = Declarations::from_file(file)?;
        let projection = super::super::resolve(&declarations)?;
        let pass = projection.json(crate::nix::Attribute::Pass);
        Ok(pass
            .pointer("/mappings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("id")?.as_str().map(str::to_owned))
            .collect())
    }

    /// The scope lists an entry bob holds and one that is composed and stored
    /// nowhere; neither yields a mapping for alice.
    #[test]
    fn a_scoped_mirror_covers_the_stored_entries_its_users_hold() {
        assert_eq!(
            scoped_mirror("scopes = [\"deploy\"]").unwrap(),
            ["m.alice.host", "m.alice.token"]
        );
        assert_eq!(
            scoped_mirror("scopes = [\"deploy\"]\nnames = [\"t*\", \"o*\"]").unwrap(),
            ["m.alice.token"]
        );
        assert_eq!(scoped_mirror("scopes = []").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_mirror_naming_an_undeclared_scope_is_refused() {
        let refused = scoped_mirror("scopes = [\"nightly\"]").unwrap_err();
        assert!(matches!(refused, Error::DeclarationInvalid { .. }));
        assert!(refused.to_string().contains("'nightly'"), "{refused}");
    }

    #[test]
    fn a_later_file_replaces_a_mapping_by_name_and_keeps_the_others() {
        let mut base = BTreeMap::from([(
            "pass".to_owned(),
            json!({ "store": "/a", "mappings": { "one": 1, "two": 2 } }),
        )]);
        overlay(
            &mut base,
            BTreeMap::from([(
                "pass".to_owned(),
                json!({ "mappings": { "two": 22, "three": 3 } }),
            )]),
        );
        assert_eq!(
            base.get("pass").cloned().unwrap_or_default(),
            json!({ "store": "/a", "mappings": { "one": 1, "two": 22, "three": 3 } })
        );
    }
}
