//! One SSH snapshot per rollout, refreshed for transfers and again before revocation.
use super::machines::Machines;
use super::{Progress, Result, Workspace, fail};
use crate::host::{self, Installation, ObservationError, deploy};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::thread;

const JOBS: usize = 4;
type Observation = std::result::Result<Installation, ObservationError>;

#[derive(Default)]
pub(super) struct Snapshot(BTreeMap<String, Observation>);

impl Snapshot {
    pub(super) fn installation(
        &self,
        machine: &str,
    ) -> std::result::Result<&Installation, &'static str> {
        match self.0.get(machine) {
            Some(Ok(status)) => Ok(status),
            Some(Err(ObservationError::Unreachable)) => Err("unreachable"),
            _ => Err("unknown installation"),
        }
    }

    pub(super) fn query<'a>(machines: impl Iterator<Item = &'a Machines<'a>>) -> Self {
        let addresses: BTreeMap<_, _> = machines.flat_map(Machines::addresses).collect();
        let mut snapshot = Self::default();
        snapshot.refresh(addresses);
        snapshot
    }

    fn refresh(&mut self, addresses: BTreeMap<&str, &str>) {
        let mut pending = addresses.into_iter();
        while pending.len() > 0 {
            thread::scope(|scope| {
                let requests: Vec<_> = pending
                    .by_ref()
                    .take(JOBS)
                    .map(|(name, address)| {
                        (
                            name,
                            scope.spawn(move || host::observe(name, address, false)),
                        )
                    })
                    .collect();
                for (name, result) in requests {
                    self.0
                        .insert(name.to_owned(), result.join().expect("observation worker"));
                }
            });
        }
    }

    pub(super) fn deploy<'a>(
        &mut self,
        ws: &Workspace,
        progress: &dyn Progress,
        machines: impl Iterator<Item = &'a Machines<'a>>,
    ) -> Result<()> {
        let stale: BTreeMap<_, _> = machines.flat_map(|m| m.stale(self)).collect();
        if stale.is_empty() {
            return Ok(());
        }
        let targets: Vec<_> = stale.keys().copied().collect();
        let mode = deploy::Mode::Install {
            changed: false,
            rollback: false,
        };
        let deployment =
            deploy::prepare(ws, deploy::Targets::Named(&targets, None), mode, progress)?;
        let mut failed = BTreeSet::new();
        deployment.run(
            NonZeroUsize::new(JOBS).expect("positive fanout"),
            false,
            progress,
            |result| {
                if result.status != deploy::Status::Installed {
                    failed.insert(result.name);
                }
            },
        );
        self.refresh(stale);
        if failed.is_empty() {
            return Ok(());
        }
        Err(fail(format!(
            "Deployment failed or was not acknowledged on {failed:?}. Retry --deploy."
        )))
    }
}
