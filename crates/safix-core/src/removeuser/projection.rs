//! Reject changes outside the reviewed removal, including computed Nix side effects.
use super::{Request, refuse};
use crate::{
    Result, Workspace,
    model::{Origin, Placement},
    nix::Attribute,
};
use serde_json::Value;
use std::collections::BTreeSet;

const UNCHANGED: &[Attribute] = &[
    Attribute::OnboardingHook,
    Attribute::EnrollHook,
    Attribute::AgePlugins,
    Attribute::RequireReason,
    Attribute::Rotation,
    Attribute::Stores,
    Attribute::Bridge,
    Attribute::Keepassxc,
    Attribute::Pass,
    Attribute::Bitwarden,
    Attribute::OnePassword,
    Attribute::VaultDeclared,
];

pub(super) fn snapshot(ws: &Workspace) -> Result<()> {
    let mut attributes = vec![
        Attribute::Signing,
        Attribute::GovernedFiles,
        Attribute::Audiences,
        Attribute::Placements,
        Attribute::Contract,
        Attribute::Delegation,
        Attribute::Recipients,
        Attribute::Subjects,
    ];
    attributes.extend_from_slice(UNCHANGED);
    ws.snapshot_inputs(&attributes)
}

fn different(place: &str) -> crate::Error {
    refuse(format!(
        "Unreviewed change to {place}. Edit the computed declaration by hand."
    ))
}

fn drop_name(list: &mut Value, name: &str) {
    if let Some(names) = list.as_array_mut() {
        names.retain(|n| n != name);
    }
}

fn retarget(subjects: &mut Value, request: &Request<'_>) -> Result<()> {
    let name = request.name;
    for field in ["services", "machines"] {
        if let Some(records) = subjects.get_mut(field).and_then(Value::as_object_mut) {
            for record in records.values_mut() {
                if record["owner"] == name {
                    record["owner"] = request.owner()?.into();
                }
            }
        }
    }
    if let Some(groups) = subjects.get_mut("groups").and_then(Value::as_object_mut) {
        for group in groups.values_mut() {
            drop_name(&mut group["members"], name);
        }
    }
    if let Some(list) = subjects.get_mut("subjects") {
        drop_name(list, name);
    }
    if let Some(managed) = subjects.get_mut("managedBy").and_then(Value::as_object_mut) {
        managed.remove(name);
    }
    if let Some(managers) = subjects.get_mut("managers").and_then(Value::as_object_mut) {
        for names in managers.values_mut().filter_map(Value::as_array_mut) {
            if names.iter().any(|n| n == name) {
                names.retain(|n| n != name);
                if names.is_empty() {
                    names.push(request.owner()?.into());
                }
            }
        }
    }
    Ok(())
}

fn delivery(contract: &mut Value, next: &Workspace) -> Result<()> {
    let Some(profiles) = contract.get_mut("profiles").and_then(Value::as_object_mut) else {
        return Err(different("profiles"));
    };
    for entries in profiles.values_mut().filter_map(Value::as_object_mut) {
        for (name, entry) in entries {
            if let Some(key) = entry["placement"].as_str() {
                let users = next
                    .placements()?
                    .0
                    .iter()
                    .filter(|(_, entries)| entries.contains_key(key))
                    .map(|(user, _)| Value::String(user.clone()))
                    .collect();
                if entry["holders"].is_array() {
                    entry["holders"] = Value::Array(users);
                }
            } else if entry["holders"]
                .as_array()
                .is_some_and(|names| !names.is_empty())
            {
                return Err(different(name));
            }
        }
    }
    Ok(())
}

fn subjects(ws: &Workspace, next: &Workspace, request: &Request<'_>) -> Result<()> {
    let name = request.name;
    for attribute in [
        Attribute::Signing,
        Attribute::Recipients,
        Attribute::Delegation,
        Attribute::Subjects,
        Attribute::GovernedFiles,
        Attribute::Contract,
    ] {
        let mut expected = ws.signed_input(attribute)?.clone();
        let actual = next.signed_input(attribute)?;
        match attribute {
            Attribute::Signing => {
                if let Some(signers) = expected.get_mut("signers").and_then(Value::as_object_mut) {
                    signers.remove(name);
                }
            }
            Attribute::Recipients => {
                if let Some(keys) = expected.as_object_mut() {
                    keys.remove(name);
                }
            }
            Attribute::Delegation | Attribute::Subjects => retarget(&mut expected, request)?,
            Attribute::GovernedFiles => {
                for field in ["required", "managed"] {
                    let list = expected.get_mut(field).ok_or_else(|| different(field))?;
                    list.clone_from(actual.get(field).ok_or_else(|| different(field))?);
                }
            }
            Attribute::Contract => delivery(&mut expected, next)?,
            _ => return Err(different(attribute.declared_as())),
        }
        if expected != *actual {
            return Err(different(attribute.declared_as()));
        }
    }
    Ok(())
}

// File names and the records derived from the audience may move. Everything
// else, including the full generator and delivery settings, must survive.
fn settings(entry: &Value, moving: bool) -> Result<impl Iterator<Item = (&String, &Value)>> {
    let fields = entry.as_object().ok_or_else(|| different("placement"))?;
    Ok(fields.iter().filter(move |(field, _)| {
        !moving
            || !matches!(
                field.as_str(),
                "owner"
                    | "origin"
                    | "file"
                    | "key"
                    | "public"
                    | "statement"
                    | "definitionRecord"
                    | "stampRecord"
                    | "audienceRecord"
                    | "logicalFile"
                    | "logicalPublic"
                    | "logicalRecord"
                    | "logicalStamp"
                    | "logicalAudience"
            )
    }))
}

fn audience<'a>(ws: &'a Workspace, entry: &Placement) -> Result<BTreeSet<&'a str>> {
    crate::fix::file_audience(ws.audiences()?, &entry.file)
        .map(|a| a.audience.iter().map(String::as_str).collect())
        .ok_or_else(|| different(&entry.file))
}

fn declaration<'a>(all: &'a Value, person: &str, name: &str) -> Result<&'a Value> {
    all.get(person)
        .and_then(|entries| entries.get(name))
        .ok_or_else(|| different(name))
}

fn placements(ws: &Workspace, next: &Workspace, request: &Request<'_>) -> Result<()> {
    let before = ws.signed_input(Attribute::Placements)?;
    let after = next.signed_input(Attribute::Placements)?;
    let mut expected = BTreeSet::new();
    for (person, entries) in &ws.placements()?.0 {
        for (name, entry) in entries {
            let transfer = entry.owner == request.name;
            if (transfer && request.discard) || (person == request.name && !transfer) {
                continue;
            }
            let owner = if transfer {
                request.owner()?
            } else {
                &entry.owner
            };
            let user = if person == request.name {
                owner
            } else {
                person.as_str()
            };
            expected.insert((user, name));
            let result = next.resolve(user, name)?;
            if entry.origin == Origin::Shared && owner == user {
                continue;
            }
            let mut readers = audience(ws, entry)?;
            let moving = readers.remove(request.name);
            if moving && (transfer || entry.shared) && !request.discard {
                readers.insert(request.owner()?);
            }
            let old = declaration(before, person, name)?;
            let new = declaration(after, user, name)?;
            if result.owner != owner
                || result.origin != entry.origin
                || entry.logical_key.as_ref().unwrap_or(&entry.key)
                    != result.logical_key.as_ref().unwrap_or(&result.key)
                || !settings(old, moving)?.eq(settings(new, moving)?)
                || readers != audience(next, result)?
            {
                return Err(different(name));
            }
        }
    }
    for (person, entries) in &next.placements()?.0 {
        for name in entries.keys() {
            if !expected.contains(&(person.as_str(), name)) {
                return Err(different(name));
            }
        }
    }
    Ok(())
}

pub(super) fn validate(ws: &Workspace, next: &Workspace, request: &Request<'_>) -> Result<()> {
    if ws.resolved_without_nix() {
        return Ok(());
    }
    for &attribute in UNCHANGED {
        if ws.signed_input(attribute)? != next.signed_input(attribute)? {
            return Err(different(attribute.declared_as()));
        }
    }
    subjects(ws, next, request)?;
    placements(ws, next, request)
}
