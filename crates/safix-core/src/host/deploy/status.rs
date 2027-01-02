//! Compare only evidence obtained by SSH, not local transfer receipts.
use super::{Bundle, Candidate, Deployment, Machine, Result, Workspace};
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

/// Ciphertext and service-action evidence, independent of the complete system plan.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Values {
    /// All declared values and their known consumers match.
    Current,
    /// The installed generation does not contain these current documents.
    WaitingForRebuild {
        /// Declared names, never contents.
        entries: std::collections::BTreeSet<String>,
    },
    /// A missing receipt or consumer action prevents confirmation.
    Unknown {
        /// A value-free diagnostic.
        reason: &'static str,
    },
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
    /// Separate evidence when the full deployment cannot be compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Values>,
}

impl Deployment {
    /// Consume a status-only deployment without sending any payloads.
    #[must_use]
    pub fn comparisons(self) -> Vec<Comparison> {
        self.ready
            .into_iter()
            .map(|target| Comparison {
                name: target.report.name,
                status: target
                    .comparison
                    .as_ref()
                    .map_or(State::Unknown, |v| v.status),
                reason: target.comparison.as_ref().and_then(|v| v.reason),
                values: target.comparison.and_then(|v| v.values),
            })
            .collect()
    }
}

pub(super) struct Outcome {
    pub(super) status: State,
    reason: Option<&'static str>,
    values: Option<Values>,
}

pub(super) fn compare_all(
    ws: &Workspace,
    candidates: &[Candidate],
    jobs: std::num::NonZeroUsize,
) -> Result<Vec<Outcome>> {
    let mut states = Vec::with_capacity(candidates.len());
    for batch in candidates.chunks(jobs.get()) {
        std::thread::scope(|scope| {
            let queries: Vec<_> = batch
                .iter()
                .map(|candidate| {
                    scope.spawn(move || {
                        let report = &candidate.report;
                        observe(
                            &report.name,
                            report.address.as_deref().unwrap_or_default(),
                            candidate.bundle.manifest.user_mode,
                        )
                    })
                })
                .collect();
            for (candidate, query) in batch.iter().zip(queries) {
                let result = query
                    .join()
                    .map_err(|_| super::fail("status worker stopped"))?;
                states.push(compare(ws, candidate, result)?);
            }
            Ok::<_, crate::Error>(())
        })?;
    }
    Ok(states)
}

fn compare(
    ws: &Workspace,
    candidate: &Candidate,
    observation: std::result::Result<crate::host::Installation, ObservationError>,
) -> Result<Outcome> {
    let Candidate {
        report,
        bundle,
        sources,
    } = candidate;
    let installed = match observation {
        Ok(record) => record,
        Err(error) => {
            let unreachable = error == ObservationError::Unreachable;
            let detail = if unreachable {
                "SSH connection or authentication failed"
            } else {
                "no usable installation report"
            };
            return Ok(Outcome {
                status: if unreachable {
                    State::Unreachable
                } else {
                    State::Unknown
                },
                reason: error.reason(),
                values: sources.as_ref().map(|_| Values::Unknown {
                    reason: error.reason().unwrap_or(detail),
                }),
            });
        }
    };
    let status = classify(report, bundle, &installed)?;
    let values = sources
        .as_ref()
        .filter(|_| installed.bundle.is_none())
        .map(|paths| {
            crate::service_rotation::rollout::compare_values(
                ws,
                &bundle.manifest,
                paths,
                &installed,
            )
        });
    Ok(Outcome {
        status,
        reason: None,
        values,
    })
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
