//! A rotation changes one entry, not all keys sharing its ciphertext.

use super::{Answers, Entry, Resolution, Side, equal, fail};
use crate::{Result, Workspace, service_rotation};

impl Resolution<'_> {
    fn ancestor(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Some(inputs) = &self.signed {
            return Ok(inputs.versions(path)?[0].map(<[u8]>::to_vec));
        }
        if let Some(stages) = self.index.get(path) {
            return self.repo.stage_blob(stages, stages.base.as_deref());
        }
        let base = self
            .repo
            .text(&["merge-base", "HEAD", &self.operation.incoming])?;
        self.repo.at(&base, path)
    }

    fn key_changes(&mut self, entry: &Entry<'_>) -> Result<(bool, bool)> {
        if let Some(values) = entry.version(&self.docs) {
            return Ok((
                !equal(values.base.as_ref(), values.ours.as_ref()),
                !equal(values.base.as_ref(), values.theirs.as_ref()),
            ));
        }
        // A statement or record alone can conflict. Git may have staged
        // a document containing a change to a different key.
        let p = entry.placement;
        let path = &p.file;
        let base = self.ancestor(path)?;
        let mut changed = |side, stage| {
            let bytes = self.record(path, side)?;
            if bytes == base {
                return Ok(false);
            }
            self.read_entries(path, 1, base.as_deref())?;
            self.read_entries(path, stage, bytes.as_deref())?;
            let value = |n| {
                self.opened
                    .get(&(path.clone(), n))
                    .and_then(|e| e.get(&p.key))
            };
            Ok(!equal(value(1), value(stage)))
        };
        Ok((changed(Side::Ours, 2)?, changed(Side::Theirs, 3)?))
    }

    pub(super) fn rotation(
        &mut self,
        ws: &Workspace,
        group: &[Entry<'_>],
        answers: &mut Answers<'_>,
    ) -> Result<Option<Side>> {
        let [entry] = group else { return Ok(None) };
        let p = entry.placement;
        if !service_rotation::declared(p) || self.operation.incoming == "HEAD" {
            return Ok(None);
        }
        let path = service_rotation::path(p);
        if self.signed.as_ref().is_some_and(|s| !s.touched(&path)) {
            return Ok(None);
        }
        let base = self.ancestor(&path)?;
        let ours = self.record(&path, Side::Ours)?;
        let theirs = self.record(&path, Side::Theirs)?;
        if base.is_none() && ours.is_none() && theirs.is_none() {
            return Ok(None);
        }
        let (mut left, mut right) = self.key_changes(entry)?;
        left |= base != ours;
        right |= base != theirs;
        for member in [&p.definition_record, &p.stamp_record] {
            let common = self.ancestor(member)?;
            left |= self.record(member, Side::Ours)? != common;
            right |= self.record(member, Side::Theirs)? != common;
        }
        if left && right {
            return Err(fail(format!(
                "Both branches changed the rotation of {}. Abort the merge and reconcile that credential at HEAD and {} with the service before merging again.",
                entry.qualified, self.operation.incoming
            )));
        }
        let mut explicit = None;
        answers.named(entry.name, &entry.qualified, &mut explicit)?;
        let (side, selected) = if right {
            (Side::Theirs, theirs)
        } else {
            (Side::Ours, ours)
        };
        if (left || right) && explicit.is_some_and(|choice| choice != side) {
            return Err(fail(format!(
                "Merge {} without a side choice to preserve its rotation.",
                entry.qualified
            )));
        }
        if let Some(bytes) = selected {
            service_rotation::check_record(ws, p, &bytes)?;
        }
        Ok(Some(side))
    }
}
