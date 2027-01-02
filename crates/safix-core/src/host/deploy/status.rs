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
    /// Why no installation could be reported on this boot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl Deployment {
    /// Consume a status-only deployment without sending any payloads.
    #[must_use]
    pub fn comparisons(self) -> Vec<Comparison> {
        self.ready
            .into_iter()
            .map(|target| Comparison {
                name: target.report.name,
                status: target.comparison.map_or(State::Unknown, |v| v.0),
                reason: target.comparison.and_then(|v| v.1),
            })
            .collect()
    }
}

pub(super) type Outcome = (State, Option<&'static str>);

pub(super) fn compare_all(
    candidates: &[(Machine, Bundle)],
    jobs: std::num::NonZeroUsize,
) -> Result<Vec<Outcome>> {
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

fn compare(report: &Machine, bundle: &Bundle) -> Result<Outcome> {
    let address = report.address.as_deref().unwrap_or_default();
    let installed = match observe(&report.name, address, bundle.manifest.user_mode) {
        Ok(record) => record,
        Err(ObservationError::Unreachable) => return Ok((State::Unreachable, None)),
        Err(error) => return Ok((State::Unknown, error.reason())),
    };
    classify(report, bundle, &installed).map(|state| (state, None))
}

fn classify(
    report: &Machine,
    bundle: &Bundle,
    installed: &crate::host::Installation,
) -> Result<State> {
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
    let Some(fingerprint) = &installed.bundle else {
        return Ok(State::Unknown);
    };
    if fingerprint == &bundle.fingerprint()? {
        return Ok(if installed.entries == bundle.entries()? {
            State::Current
        } else {
            State::Unknown
        });
    }
    Ok(match (&installed.lineage, Lineage::of(bundle)?) {
        (None, _) => State::Behind,
        (Some(remote), Some(local))
            if installed.channel
                && remote.tip == local.tip
                && installed.entries == bundle.entries()? =>
        {
            State::Current
        }
        (Some(remote), Some(local)) if local.succeeds(remote) => State::Behind,
        (Some(remote), Some(local)) if remote.succeeds(&local) => State::Ahead,
        _ => State::Unknown,
    })
}
