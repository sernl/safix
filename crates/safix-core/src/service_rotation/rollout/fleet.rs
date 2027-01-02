//! One SSH snapshot per rollout, refreshed for transfers and again before revocation.
use super::machines::Machines;
use super::{Progress, Result, Workspace};
use crate::host::{self, Installation, ObservationError, deploy};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::thread;

const JOBS: usize = 4;
type Observation = std::result::Result<Installation, ObservationError>;

#[derive(Default)]
pub(super) struct Snapshot {
    observations: BTreeMap<String, Observation>,
    excluded: BTreeSet<String>,
}

impl Snapshot {
    pub(super) fn exclude_document(&mut self, inventory: &super::Inventory<'_>, file: &str) {
        self.excluded
            .extend(inventory.consumers(file).map(str::to_owned));
    }

    // A bundle contains all the machine's credentials, including any whose
    // copies failed to converge. Another credential must not bypass that stop.
    pub(super) fn exclude(&mut self, machines: &Machines<'_>) {
        self.excluded
            .extend(machines.addresses().map(|(name, _)| name.to_owned()));
    }

    pub(super) fn installation(
        &self,
        machine: &str,
    ) -> std::result::Result<&Installation, &'static str> {
        if self.excluded.contains(machine) {
            return Err("deployment blocked or not acknowledged");
        }
        match self.observations.get(machine) {
            Some(Ok(status)) => Ok(status),
            Some(Err(ObservationError::Unreachable)) => Err("unreachable"),
            Some(Err(error)) => Err(error.reason().unwrap_or("unknown installation")),
            None => Err("unknown installation"),
        }
    }

    pub(super) fn query<'a>(machines: impl Iterator<Item = &'a Machines<'a>>) -> Self {
        let addresses: BTreeMap<_, _> = machines.flat_map(Machines::addresses).collect();
        let mut snapshot = Self::default();
        snapshot.refresh(addresses, None);
        snapshot
    }

    pub(super) fn advisory(machines: &Machines<'_>) -> Self {
        let mut snapshot = Self::default();
        let now = std::time::Instant::now();
        let deadline = now
            .checked_add(std::time::Duration::from_secs(5))
            .unwrap_or(now);
        snapshot.refresh(machines.addresses().collect(), Some(deadline));
        snapshot
    }

    fn refresh(&mut self, addresses: BTreeMap<&str, &str>, deadline: Option<std::time::Instant>) {
        let mut pending = addresses.into_iter();
        while pending.len() > 0 && deadline.is_none_or(|d| std::time::Instant::now() < d) {
            thread::scope(|scope| {
                let requests: Vec<_> = pending
                    .by_ref()
                    .take(JOBS)
                    .map(|(name, address)| {
                        (
                            name,
                            scope.spawn(move || match deadline {
                                Some(d) => host::observe_until(name, address, false, d),
                                None => host::observe(name, address, false),
                            }),
                        )
                    })
                    .collect();
                for (name, result) in requests {
                    self.observations.insert(
                        name.to_owned(),
                        result.join().unwrap_or(Err(ObservationError::Unknown)),
                    );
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
        let stale: BTreeMap<_, _> = machines
            .flat_map(|m| m.stale(self))
            .filter(|(name, _)| !self.excluded.contains(*name))
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let targets: Vec<_> = stale.keys().copied().collect();
        let mode = deploy::Mode::Install {
            changed: false,
            rollback: false,
        };
        let jobs = NonZeroUsize::new(JOBS).ok_or_else(super::invalid)?;
        let deployment = deploy::prepare(
            ws,
            deploy::Targets::Named(&targets, None),
            mode,
            jobs,
            progress,
        )?;
        let excluded = &mut self.excluded;
        deployment.run(jobs, false, progress, |result| {
            if result.status != deploy::Status::Installed {
                excluded.insert(result.name);
            }
        });
        self.refresh(stale, None);
        Ok(())
    }
}
