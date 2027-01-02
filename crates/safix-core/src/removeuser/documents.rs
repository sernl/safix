//! Transfer by logical entry, never by copying a document to a wider audience.

use super::{Request, refuse, write};
use crate::ciphertext::{Format, Identities};
use crate::merge::{Entries, layouts};
use crate::model::Placement;
use crate::{Progress, Result, Workspace, age_audience, exposure, fix, service_rotation};
use std::collections::{BTreeMap, BTreeSet};

struct Transfer<'a> {
    old: &'a Placement,
    new: Option<&'a Placement>,
    exposed: bool,
}

pub(super) struct Plan<'a> {
    entries: Vec<Transfer<'a>>,
    affected: BTreeSet<&'a str>,
}

fn readers<'a>(ws: &'a Workspace, file: &str) -> Result<&'a [String]> {
    fix::file_audience(ws.audiences()?, file)
        .map(|a| a.recipients.as_slice())
        .ok_or_else(|| refuse(format!("No audience for {file}.")))
}

fn destination<'a>(
    ws: &'a Workspace,
    request: &Request<'_>,
    old: &Placement,
    name: &str,
) -> Result<Option<&'a Placement>> {
    if old.owner != request.name {
        return ws.resolve(&old.owner, name).map(Some);
    }
    if old.shared
        && let Some(entry) = ws
            .placements()?
            .0
            .values()
            .filter_map(|p| p.get(name))
            .find(|p| p.shared)
    {
        return Ok(Some(entry));
    }
    if request.discard {
        return Ok(None);
    }
    let next = request.owner()?;
    let entry = ws.resolve(next, name)?;
    let keys = ws
        .recipients()?
        .0
        .get(next)
        .ok_or_else(|| refuse("Successor has no key."))?;
    if entry.owner != next || !readers(ws, &entry.file)?.iter().any(|k| keys.contains(k)) {
        return Err(refuse(format!("{next} cannot take over {name}.")));
    }
    Ok(Some(entry))
}

impl<'a> Plan<'a> {
    pub fn review(
        ws: &'a Workspace,
        next: &'a Workspace,
        request: &Request<'_>,
        progress: &dyn Progress,
    ) -> Result<Self> {
        let keys = ws
            .recipients()?
            .0
            .get(request.name)
            .map_or(&[][..], Vec::as_slice);
        for audience in next.audiences()?.0.values() {
            if audience.recipients.iter().any(|k| keys.contains(k)) {
                return Err(refuse(
                    "A departing identity still has a route to a file. Review duplicate recipients.",
                ));
            }
        }
        let mut sources = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut entries = Vec::new();
        let mut affected = BTreeSet::new();
        for (user, held) in &ws.placements()?.0 {
            for (name, old) in held {
                if old.owner != *user || !sources.insert(&old.stamp_record) {
                    continue;
                }
                let new = destination(next, request, old, name)?;
                let before = readers(ws, &old.file)?;
                let mut exposed = before.iter().any(|k| keys.contains(k));
                if let Some(entry) = new {
                    if !targets.insert(&entry.stamp_record) {
                        return Err(refuse(format!(
                            "Two entries would overwrite {name}. Choose a different successor."
                        )));
                    }
                    let after = readers(next, &entry.file)?;
                    if after.is_empty() && ws.vault_exists(&old.file)? {
                        return Err(refuse(format!("No reader would remain for {name}.")));
                    }
                    exposed |= before.iter().any(|key| !after.contains(key));
                    if entry.file == old.file
                        && entry.key == old.key
                        && after == before
                        && entry.stamp_record == old.stamp_record
                    {
                        continue;
                    }
                    affected.insert(entry.file.as_str());
                    let action = exposure::remedy(ws, user, name, old)?.replacen(
                        &format!(" {user} "),
                        &format!(" {} ", entry.owner),
                        1,
                    );
                    progress.write(&format!(
                        "  {user} {name} -> {} {name}: {action}\n",
                        entry.owner
                    ));
                } else {
                    if service_rotation::phase(ws, old)?.is_some() {
                        return Err(refuse(format!(
                            "Finish the service rotation of {name} before discarding it."
                        )));
                    }
                    progress.write(&format!("  discard {user} {name}\n"));
                }
                affected.insert(old.file.as_str());
                entries.push(Transfer { old, new, exposed });
            }
        }
        Ok(Self { entries, affected })
    }

    pub fn apply(
        &self,
        ws: &Workspace,
        next: &Workspace,
        record: &mut exposure::Record,
    ) -> Result<bool> {
        let ids = Identities::from_environment()?;
        let mut docs = BTreeMap::new();
        for (file, layout) in layouts(ws.placements()?)? {
            if self.affected.contains(file.as_str()) && ws.vault_exists(&file)? {
                let entries = layout.open(&ws.vault_absolute(&file)?, &ids)?;
                if entries.keys().any(|key| !layout.keys.contains(key)) {
                    return Err(refuse(format!(
                        "Review undeclared values in {file} before removing access."
                    )));
                }
                docs.insert(file, entries);
            }
        }
        let mut changed = false;
        let mut outgoing = Vec::new();
        for Transfer { old, new, exposed } in &self.entries {
            transfer_records(ws, next, old, *new)?;
            if let Some(value) = docs.get_mut(&old.file).and_then(|d| d.remove(&old.key))
                && let Some(entry) = new
            {
                if !value.is_empty() && (*exposed || record.open(ws, old)?) {
                    record.mark(next, entry)?;
                    changed = true;
                }
                outgoing.push((*entry, value));
            }
        }
        for (entry, value) in outgoing {
            if docs
                .entry(entry.file.clone())
                .or_default()
                .insert(entry.key.clone(), value)
                .is_some()
            {
                return Err(refuse("Transfer would replace an unrelated value."));
            }
        }
        seal(next, docs, &ids)?;
        Ok(changed)
    }
}

fn remove(ws: &Workspace, file: &str) -> Result<()> {
    if ws.vault_exists(file)? {
        std::fs::remove_file(ws.vault_absolute(file)?).map_err(|cause| {
            crate::Error::FileUnwritable {
                path: file.into(),
                cause,
            }
        })?;
    }
    Ok(())
}

fn transfer_records(
    ws: &Workspace,
    next: &Workspace,
    old: &Placement,
    new: Option<&Placement>,
) -> Result<()> {
    for (source, target) in [
        (Some(&old.stamp_record), new.map(|p| &p.stamp_record)),
        (
            Some(&old.definition_record),
            new.map(|p| &p.definition_record),
        ),
        (old.public.as_ref(), new.and_then(|p| p.public.as_ref())),
    ] {
        if source == target {
            continue;
        }
        if let Some(source) = source
            && ws.vault_exists(source)?
        {
            if let Some(target) = target {
                if next.vault_exists(target)? {
                    return Err(refuse(format!("Review existing record {target}.")));
                }
                let bytes = std::fs::read(ws.vault_absolute(source)?).map_err(|cause| {
                    crate::Error::FileUnreadable {
                        path: source.clone(),
                        cause,
                    }
                })?;
                write(next.vault_absolute(target)?, &bytes)?;
            }
            remove(next, source)?;
        }
    }
    if let Some(path) = &old.audience_record {
        remove(next, path)?;
    }
    if let Some(entry) = new
        && service_rotation::phase(ws, old)?.is_some()
    {
        service_rotation::transfer(ws, next, old, entry)?;
    }
    Ok(())
}

fn seal(ws: &Workspace, docs: BTreeMap<String, Entries>, ids: &Identities) -> Result<()> {
    let layouts = layouts(ws.placements()?)?;
    for (file, entries) in docs {
        if entries.is_empty() {
            remove(ws, &file)?;
            continue;
        }
        let layout = layouts
            .get(&file)
            .ok_or_else(|| refuse(format!("No destination for {file}.")))?;
        let audience = readers(ws, &file)?;
        let path = ws.vault_absolute(&file)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|cause| crate::Error::FileUnwritable {
                path: file.clone(),
                cause,
            })?;
        }
        layout.seal(&path, &entries, audience, ids)?;
        if layout.format == Format::Age {
            let record = age_audience::record_for(ws.placements()?, &file)
                .ok_or_else(|| refuse("Missing raw age audience record."))?;
            let bytes = std::fs::read(path)
                .map_err(|cause| crate::Error::FileUnreadable { path: file, cause })?;
            age_audience::write(
                ws,
                record,
                &age_audience::line(&age_audience::audience_digest(audience), &bytes),
            )?;
        }
    }
    Ok(())
}
