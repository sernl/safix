//! The verification plan comes from the evaluated configuration, never the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::signing::{Roster, Signers, Statement, Verifier};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    signers: Signers,
    roster: PathBuf,
    files: BTreeMap<String, Inventory>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    owners: String,
    directory: String,
    statement: Option<PathBuf>,
    members: BTreeMap<String, Option<PathBuf>>,
}

fn refuse(reason: impl Into<String>) -> Error {
    Error::SigningRefused {
        reason: reason.into(),
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|cause| {
        refuse(format!(
            "Cannot read {}: {cause}. Restore the signed files and rebuild.",
            path.display()
        ))
    })
}

impl Inventory {
    fn verify(
        &self,
        path: &str,
        repository: &str,
        verifier: &mut Verifier<'_>,
        documents: &BTreeMap<&PathBuf, Vec<u8>>,
        unchecked: &mut BTreeSet<&PathBuf>,
    ) -> Result<()> {
        let record = Statement::verify_with(
            &read(self.statement.as_deref().ok_or_else(|| {
                refuse(format!(
                    "Missing {}. Restore it or review with safix sign {path}.",
                    crate::signing::statement_path(path)
                ))
            })?)?,
            repository,
            verifier,
            path,
            &self.directory,
        )?;
        record.verify_members(self.members.keys().map(String::as_str))?;
        for (name, source) in &self.members {
            if let Some(source) = source {
                if name == path
                    && let Some(bytes) = documents.get(source)
                {
                    record.verify_bytes(name, Some(bytes))?;
                    unchecked.remove(source);
                } else {
                    record.verify_bytes(name, Some(&read(source)?))?;
                }
            } else {
                record.verify_bytes(name, None)?;
            }
        }
        Ok(())
    }
}

pub(super) fn check(documents: &BTreeMap<&PathBuf, Vec<u8>>) -> Result<()> {
    let plan: Plan = serde_json::from_reader(std::io::stdin().lock()).map_err(|_| {
        refuse("Missing or invalid verification plan. Rebuild with the matching safix module.")
    })?;
    let mut verifier = Verifier::new(&plan.signers);
    let roster = Roster::verify_with(&read(&plan.roster)?, &mut verifier)
        .map_err(|cause| refuse(format!(".safix/roster: {cause}")))?;
    let mut unchecked: BTreeSet<_> = documents.keys().copied().collect();
    for (path, inventory) in &plan.files {
        inventory
            .verify(
                path,
                &roster.repository,
                &mut verifier,
                documents,
                &mut unchecked,
            )
            .map_err(|cause| refuse(format!("{path} ({}): {cause}", inventory.owners)))?;
    }
    if let Some(path) = unchecked.first() {
        return Err(refuse(format!(
            "{} has no signed placement. Declare it in the signed repository and rebuild.",
            path.display()
        )));
    }
    Ok(())
}
