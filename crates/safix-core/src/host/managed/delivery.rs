//! Delivery always goes through the activated, immutable system manifest.
use super::{
    Action, Bundle, Host, HostStatus, Result, State, baseline, fail, install, invalid, log,
    private, select, settings, state_root, unlink,
};
use super::{Authority, Selection, versions};
use crate::progress::Silent;
use std::{collections::BTreeMap, fs};

pub(in crate::host) fn environment() -> Result<Option<BTreeMap<String, String>>> {
    let host = Host {
        root: state_root(false)?,
        user: false,
        progress: &Silent,
    };
    if !super::enabled(&host)? {
        return Ok(None);
    }
    private(&host.root)?;
    if !install::managed_status(false)?.is_some_and(|(_, r)| r.channel) {
        return Ok(None);
    }
    let current = State::open(&host)?;
    let mut local = install::load(&current.manifest)?;
    Ok(Some(
        local
            .report
            .take()
            .and_then(|r| r.updates)
            .ok_or_else(invalid)?
            .environment,
    ))
}

pub(in crate::host) fn status(host: &Host<'_>) -> Result<HostStatus> {
    let (machine, mut installation) =
        install::managed_status(false)?.map_or((None, None), |(m, r)| (m, Some(r)));
    let last_attempt = install::managed_attempt(false)?;
    let interrupted = last_attempt.as_ref().is_some_and(|a| a.result == "pending");
    if let Some(record) = &mut installation
        && record.channel
    {
        let mut state = State::open(host)?;
        if machine.as_ref() != Some(&state.machine) {
            return Err(invalid());
        }
        let selected = state.selected(host)?;
        record.early.append(&mut state.notice.early);
        if state.notice.pending_rebuild.is_empty()
            && !state.notice.older_configuration
            && !state.notice.stale_configuration
            && state.notice.refused_entries.is_empty()
        {
            record.bundle = Some(state.selected);
            record.lineage = Some(selected.lineage);
        }
        return Ok(HostStatus {
            machine,
            user: false,
            interrupted,
            installation,
            last_attempt,
            rejected: host.rejected()?,
            fetch: state
                .fetch
                .as_ref()
                .map(|f| host.freshness(f))
                .transpose()?,
            updates: Some(state.notice),
            boot: None,
        });
    }
    Ok(HostStatus {
        machine,
        interrupted,
        installation,
        last_attempt,
        ..HostStatus::default()
    })
}

pub(in crate::host) fn execute(host: &Host<'_>, action: &Action, lock: fs::File) -> Result<()> {
    let observation = status(host)?;
    if matches!(action, Action::Status) {
        if let Some(notice) = observation.updates {
            notice.show(host.progress);
        }
        if let Some(installation) = observation.installation {
            log(
                host.progress,
                &format!("installed generation {}", installation.generation),
            );
        }
        return Ok(());
    }
    let installation = observation
        .installation
        .filter(|r| r.channel)
        .ok_or_else(invalid)?;
    let state = State::open(host)?;
    let local = install::load(&state.manifest)?;
    let config = settings(&local)?;
    if config
        .environment
        .iter()
        .any(|(k, v)| std::env::var(k).as_ref() != Ok(v))
    {
        return Err(invalid());
    }
    let deliver = || {
        install::attempt(false, || {
            let base = baseline(&local)?;
            let mut live = state.selected(host)?;
            let candidate = match action {
                Action::Receive | Action::ReceiveProtected => {
                    Bundle::receive(std::io::stdin().lock())?
                }
                Action::Fetch { scheduled } => {
                    let next = state
                        .fetch
                        .as_ref()
                        .ok_or_else(invalid)?
                        .download(&state.machine, Some(&live.documents))?;
                    let id = next.fingerprint()?;
                    if *scheduled && observation.rejected.as_ref() == Some(&id) {
                        return Err(super::super::fetch::refused(
                            "this bundle failed a protected deployment; publish a newer bundle or run host fetch to retry",
                        ));
                    }
                    if versions(&next)? == &live.lineage.tip
                        && !observation.interrupted
                        && state.notice.refused_entries.is_empty()
                        && installation.actions.iter().all(|a| a.result == "succeeded")
                    {
                        state.trust.advance(&next)?;
                        return Ok(());
                    }
                    next
                }
                Action::Update {
                    from,
                    subject,
                    machine,
                } if [subject, machine]
                    .iter()
                    .all(|v| v.as_ref().is_none_or(|v| v == &state.machine)) =>
                {
                    Bundle::open(from)?
                }
                _ => {
                    return Err(fail(
                        "this installation is managed by Nix; change its module and rebuild",
                    ));
                }
            };
            state.deliver(
                host,
                &base,
                &mut live,
                &candidate,
                matches!(action, Action::ReceiveProtected),
            )
        })
    };
    if let Action::Fetch { scheduled } = action {
        host.schedule(
            state.fetch.as_ref().ok_or_else(invalid)?,
            &state.machine,
            config.notify.as_deref(),
            *scheduled,
            lock,
            deliver,
        )
    } else {
        deliver()
    }
}

impl State {
    fn deliver(
        &self,
        host: &Host<'_>,
        base: &Bundle,
        live: &mut Selection,
        next: &Bundle,
        protected: bool,
    ) -> Result<()> {
        if next.machine() != self.machine || select::policy(base)? != select::policy(next)? {
            return Err(invalid());
        }
        let mut incoming = Self::open(host)?;
        incoming.trust = self.trust.advance(next)?;
        incoming.authority = Authority::new(next)?;
        let mut choice = Selection::from_bundle(next)?;
        let result = incoming.publish(
            host,
            install::load(&self.manifest)?,
            base,
            &mut choice,
            true,
        );
        if protected
            && let Err(error) = &result
            && incoming.slot != self.slot
            && Self::open(host)?.selected == incoming.selected
        {
            host.reject(&next.fingerprint()?)?;
            incoming.slot = self.slot;
            incoming.selected.clone_from(&self.selected);
            incoming
                .publish(host, install::load(&self.manifest)?, base, live, true)
                .map_err(|rollback| fail(format!("{error}; rollback failed: {rollback}")))?;
            return Err(fail(format!("{error}; restored previous installation")));
        }
        if result.is_ok() {
            unlink(&host.root.join("rejected.json"))?;
        }
        result
    }
}
