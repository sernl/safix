//! Compare only evidence obtained by SSH, not local transfer receipts.
use super::{Bundle, Deployment, Machine, Result};
use crate::host::{ObservationError, observe, proof::Lineage};
use serde::Serialize;

/// Relation to the operator's selected project revision.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    /// The complete bundle and service actions match.
    Current,
    /// The machine needs this update.
    Behind,
    /// The machine installed a signed descendant.
    Ahead,
    /// The selected installation has unfinished or failed service actions.
    Unhealthy,
    /// SSH failed.
    Unreachable,
    /// Evidence is missing, inconsistent or from a different branch.
    Unknown,
}

/// One machine selected for observation.
#[derive(Serialize)]
pub struct Comparison {
    /// Machine name from the project.
    pub name: String,
    /// Relation to the requested installation.
    pub status: State,
}

impl Deployment {
    /// Consume a status-only deployment without sending any payloads.
    #[must_use]
    pub fn comparisons(self) -> Vec<Comparison> {
        self.ready
            .into_iter()
            .map(|target| Comparison {
                name: target.report.name,
                status: target.comparison.unwrap_or(State::Unknown),
            })
            .collect()
    }
}

pub(super) fn compare_all(
    candidates: &[(Machine, Bundle)],
    jobs: std::num::NonZeroUsize,
) -> Result<Vec<State>> {
    let mut states = Vec::with_capacity(candidates.len());
    for batch in candidates.chunks(jobs.get()) {
        std::thread::scope(|scope| {
            let queries: Vec<_> = batch
                .iter()
                .map(|(report, bundle)| scope.spawn(move || compare(report, bundle)))
                .collect();
            for query in queries {
                let result = query
                    .join()
                    .map_err(|_| super::fail("status worker stopped"))?;
                states.push(result?);
            }
            Ok::<_, crate::Error>(())
        })?;
    }
    Ok(states)
}

fn compare(report: &Machine, bundle: &Bundle) -> Result<State> {
    let address = report.address.as_deref().unwrap_or_default();
    let installed = match observe(&report.name, address, bundle.manifest.user_mode) {
        Ok(record) => record,
        Err(ObservationError::Unknown) => return Ok(State::Unknown),
        Err(ObservationError::Unreachable) => return Ok(State::Unreachable),
    };
    if installed
        .actions
        .iter()
        .chain(installed.evidence.values().flat_map(|entry| &entry.actions))
        .any(|a| a.result != "succeeded")
    {
        return Ok(State::Unhealthy);
    }
    if report.needs_approval {
        return Ok(State::Behind);
    }
    let Some(fingerprint) = installed.bundle else {
        return Ok(State::Unknown);
    };
    if fingerprint == bundle.fingerprint()? {
        return Ok(if installed.entries == bundle.entries()? {
            State::Current
        } else {
            State::Unknown
        });
    }
    Ok(match (installed.lineage, Lineage::of(bundle)?) {
        (None, _) => State::Behind,
        (Some(remote), Some(local))
            if installed.channel
                && remote.tip == local.tip
                && installed.entries == bundle.entries()? =>
        {
            State::Current
        }
        (Some(remote), Some(local)) if local.succeeds(&remote) => State::Behind,
        (Some(remote), Some(local)) if remote.succeeds(&local) => State::Ahead,
        _ => State::Unknown,
    })
}
