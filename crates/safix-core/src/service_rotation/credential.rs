use super::{
    Files, Placement, Result, Secret, Workspace, age_audience, audience, binding, definition,
};
use super::{encrypt, fail, invalid, journal, set, stamps, storage};
use crate::model::Generator;
use std::fmt::Write as _;
use std::fs;
use zeroize::Zeroizing;

pub(super) fn names<'a>(name: &'a str, generator: &'a Generator) -> impl Iterator<Item = &'a str> {
    std::iter::once(name).chain(generator.files.keys().map(String::as_str))
}

pub(super) fn version(entry: &Placement) -> u8 {
    if entry
        .generator
        .as_ref()
        .is_some_and(|g| !g.files.is_empty())
    {
        2
    } else {
        1
    }
}

// Authenticate the layout inside the ciphertext, not just in the JSON envelope.
// A public part stays encrypted under the primary audience until publication.
fn layout(ws: &Workspace, user: &str, entry: &Placement) -> Result<String> {
    let generator = entry.generator.as_ref().ok_or_else(invalid)?;
    let mut text = binding(entry);
    for (name, field) in &generator.files {
        let part = ws.resolve(user, name)?;
        if part.public.is_none() && audience(ws, part)? != audience(ws, entry)? {
            return Err(fail(
                "Give all private credential parts the same readers before rotating.",
            ));
        }
        write!(
            text,
            "\0{name}\0{}\0{}\0{}",
            field.output.as_deref().ok_or_else(invalid)?,
            binding(part),
            part.public.as_deref().unwrap_or_default()
        )
        .map_err(|_| invalid())?;
    }
    Ok(crate::digest::sha256_hex(text.as_bytes()))
}

pub(super) fn pack(
    ws: &Workspace,
    user: &str,
    entry: &Placement,
    values: &[Secret],
) -> Result<Secret> {
    let mut header = layout(ws, user, entry)?;
    for part in values {
        write!(header, ":{}", part.len()).map_err(|_| invalid())?;
    }
    header.push('\n');
    let size = values
        .iter()
        .fold(header.len(), |n, v| n.saturating_add(v.len()));
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    bytes.extend_from_slice(header.as_bytes());
    for part in values {
        bytes.extend_from_slice(part.expose());
    }
    Secret::read_from(&mut bytes.as_slice())
}

pub(super) fn unpack(
    ws: &Workspace,
    user: &str,
    entry: &Placement,
    value: Secret,
) -> Result<Vec<Secret>> {
    if version(entry) == 1 {
        return Ok(vec![value]);
    }
    let mut segments = value.expose().splitn(2, |b| *b == b'\n');
    let header =
        std::str::from_utf8(segments.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let mut data = segments.next().ok_or_else(invalid)?;
    let mut lengths = header.split(':');
    if lengths.next() != Some(layout(ws, user, entry)?.as_str()) {
        return Err(invalid());
    }
    let g = entry.generator.as_ref().ok_or_else(invalid)?;
    let mut values = Vec::with_capacity(g.files.len().saturating_add(1));
    for _ in names("", g) {
        let len = lengths
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        let (mut part, rest) = data.split_at_checked(len).ok_or_else(invalid)?;
        values.push(Secret::read_from(&mut part)?);
        data = rest;
    }
    if lengths.next().is_some() || !data.is_empty() {
        return Err(invalid());
    }
    Ok(values)
}

pub(super) fn current(ws: &Workspace, entry: &Placement) -> Result<Option<Secret>> {
    let path = entry.public.as_ref().unwrap_or(&entry.file);
    for member in [path, &entry.stamp_record, &entry.definition_record]
        .into_iter()
        .chain(&entry.audience_record)
    {
        set::refuse_bad_repository_state(ws, &[(ws.vault_root(), member)])?;
        journal::require_committed(ws, member)?;
    }
    let Some(file) = ws.stored_at(entry)? else {
        return Ok(None);
    };
    if entry.public.is_none() {
        if let Some(record) = &entry.audience_record {
            let expected = age_audience::line(
                &audience(ws, entry)?,
                &fs::read(&file).map_err(|_| storage())?,
            );
            if ws.read_vault_relative(record)?.as_deref() != Some(expected.as_str()) {
                return Err(fail(
                    "Run safix fix --yes to record the raw age recipients before the first rotation.",
                ));
            }
        } else {
            set::refuse_recipient_drift(ws, &entry.file, &file)?;
        }
    }
    if entry.public.is_none()
        && !entry.key.is_empty()
        && let Some(text) = ws.read_vault_relative(&entry.file)?
        && crate::sops::document::keys_of(&text)?
            .get(&entry.key)
            .is_none_or(|state| state.empty)
    {
        return Ok(None);
    }
    let current = ws.stored_value(entry, &file)?;
    if current.status != 0 || current.value.is_empty() || current.value.contains_nul() {
        return Err(invalid());
    }
    Ok(Some(current.value))
}

pub(super) fn load(
    ws: &Workspace,
    user: &str,
    name: &str,
    generator: &Generator,
) -> Result<Vec<Secret>> {
    let mut values = Vec::new();
    for output in names(name, generator) {
        if let Some(value) = current(ws, ws.resolve(user, output)?)? {
            values.push(value);
        }
    }
    if !values.is_empty() && values.len() != generator.files.len().saturating_add(1) {
        return Err(fail(
            "Only part of the current credential is stored. Restore the complete credential before rotating.",
        ));
    }
    Ok(values)
}

pub(super) fn promote(
    ws: &Workspace,
    user: &str,
    name: &str,
    generator: &Generator,
    new: &[Secret],
) -> Result<Files> {
    let updated = stamps::now();
    let mut files = Files::new();
    for (output, value) in names(name, generator).zip(new) {
        let entry = ws.resolve(user, output)?;
        if let Some(path) = &entry.public {
            files.insert(path.clone(), Some(value.expose().to_vec()));
        } else {
            let prev = files.get(&entry.file).and_then(Option::as_deref);
            let bytes = encrypt(ws, entry, value, true, prev)?;
            if let Some(record) = &entry.audience_record {
                files.insert(
                    record.clone(),
                    Some(age_audience::line(&audience(ws, entry)?, &bytes).into_bytes()),
                );
            }
            files.insert(entry.file.clone(), Some(bytes));
        }
        let created = stamps::read(ws, entry)?.map_or(updated, |s| s.created);
        files.insert(
            entry.stamp_record.clone(),
            Some(stamps::line(stamps::Stamps { created, updated }).into_bytes()),
        );
        files.insert(
            entry.definition_record.clone(),
            Some(definition::line(generator).into_bytes()),
        );
    }
    Ok(files)
}
