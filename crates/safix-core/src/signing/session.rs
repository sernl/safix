//! The working paths contain verified copies, not another read of the checkout.
use super::{
    Author, BTreeMap, BTreeSet, Deserialize, Path, Result, Roster, Signers, Workspace, fail,
    inventory::{self, Inventory, put, remove},
    read, ssh, statement_path,
    trust::{self, Trust},
};
use crate::age_audience;
use crate::progress::Progress;
use std::{
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    pub signers: Signers,
}

pub(super) fn subjects(ws: &Workspace) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut subjects: BTreeMap<_, _> = ws
        .recipients()?
        .0
        .iter()
        .map(|(name, keys)| (name.clone(), keys.iter().cloned().collect::<BTreeSet<_>>()))
        .collect();
    for (name, key) in &ws.governed_files()?.recovery_keys {
        subjects.insert(format!("recovery:{name}"), BTreeSet::from([key.clone()]));
    }
    for (name, group) in &ws.subjects()?.groups {
        subjects.insert(
            format!("group:{name}"),
            group.members.iter().cloned().collect(),
        );
    }
    for name in ws.subjects()?.machines.keys() {
        subjects.entry(name.clone()).or_default();
    }
    Ok(subjects)
}

pub(super) fn require_known(roster: &Roster, file: &str, recipients: &[String]) -> Result<()> {
    if recipients.iter().any(|recipient| {
        !roster
            .recipients
            .iter()
            .any(|(name, keys)| !name.starts_with("group:") && keys.contains(recipient))
    }) {
        return Err(fail(format!(
            "{file} would grant access to a recipient absent from the trusted roster. Review with safix sign --roster."
        )));
    }
    Ok(())
}

pub(super) fn differences(ws: &Workspace, roster: &Roster, declared: &Signers) -> Result<String> {
    roster_delta(roster, declared, &subjects(ws)?)
}

pub(super) fn roster_delta(
    roster: &Roster,
    declared: &Signers,
    current: &BTreeMap<String, BTreeSet<String>>,
) -> Result<String> {
    use std::fmt::Write as _;
    let mut report = String::new();
    for name in roster
        .recipients
        .keys()
        .chain(current.keys())
        .collect::<BTreeSet<_>>()
    {
        let before = roster.recipients.get(name);
        let after = current.get(name);
        if before != after {
            let _ = writeln!(report, "{name}: {before:?} -> {after:?}");
        }
    }
    for name in roster
        .signers
        .keys()
        .chain(declared.keys())
        .collect::<BTreeSet<_>>()
    {
        let before = roster.signers.get(name);
        let after = declared.get(name);
        let render = |s: &super::Signer| -> Result<String> {
            Ok(format!(
                "{} directories {:?}",
                super::fingerprint(&s.key)?,
                s.directories
            ))
        };
        if before != after {
            let _ = writeln!(
                report,
                "signer {name}: {:?} -> {:?}",
                before.map(render).transpose()?,
                after.map(render).transpose()?
            );
        }
    }
    Ok(report)
}

/// A CLI invocation's explicit replay and recipient decisions.
#[derive(Default, Debug, Clone, Copy)]
pub struct Options {
    /// Accept and report older signed statements for this invocation only.
    pub allow_older: bool,
    /// The person has just reviewed the displayed recipients.
    pub accept_recipients: bool,
    /// Do not ask for approval in unattended jobs.
    pub unattended: bool,
    /// List obsolete statements for a confirmed prune instead of stopping at the first.
    pub pruning: bool,
}

pub(crate) struct Session {
    pub(super) roster: Roster,
    documents: Snapshot,
    readable: Option<Snapshot>,
    pub(crate) orphans: Vec<String>,
    author: OnceLock<Author>,
    pub(crate) options: Options,
    enrollment: Option<(Vec<u8>, Vec<u8>)>,
}

struct Snapshot {
    files: Mutex<Inventory>,
    directory: ssh::Directory,
}

impl Snapshot {
    fn load(
        ws: &Workspace,
        root: &Path,
        mut files: Inventory,
        roster: &Roster,
        trust: &mut Trust,
        allow: bool,
    ) -> Result<Self> {
        let branch = trust::branch(ws, root)?;
        let shallow = trust::shallow(ws, root)?;
        let directory = ssh::Directory::new()?;
        for (path, doc) in &mut files {
            let serial = doc.load(root, path, roster, &directory.0)?;
            if root != ws.vault_root() && serial == 0 {
                continue;
            }
            let highest = if shallow {
                0
            } else {
                doc.history(ws, root, path, roster)?
            };
            trust.observe(&branch, path, serial, highest, allow)?;
        }
        Ok(Self {
            files: Mutex::new(files),
            directory,
        })
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    pub(crate) fn open(ws: &Workspace, options: Options) -> Result<Option<Self>> {
        let declared = ws.signing_declaration()?;
        let _lock = declared.is_some().then(|| trust::lock(ws)).transpose()?;
        let local = Trust::load(ws)?;
        let pins = trust::ci()?;
        let Some(declared) = declared else {
            if local.is_some() || pins.is_some() {
                return Err(fail(
                    "Signing is no longer declared. Restore the declaration or review the removal with safix trust --forget.",
                ));
            }
            return Ok(None);
        };
        if pins.is_none() && local.is_none() {
            return Err(fail(
                "Signing is required. Compare fingerprints with safix trust or adopt this repository with safix sign --adopt.",
            ));
        }
        let bytes = trust::current(ws)?;
        let roster = trust::verify_chain(ws, &bytes, local.as_ref(), pins.as_ref())?;
        let changes = differences(ws, &roster, &declared.signers)?;
        if !changes.is_empty() {
            return Err(fail(format!(
                "The trusted roster differs from the declarations:\n{changes}Review with safix sign --roster."
            )));
        }
        let mut trust = local.unwrap_or_default();
        trust.advance(&roster, &bytes);
        let session = Self::snapshot(ws, options, roster, &mut trust)?;
        if pins.is_none() {
            trust.save(ws)?;
        }
        Ok(Some(session))
    }

    pub(crate) fn enrolling(&self, ws: &Workspace) -> Result<Self> {
        let mut trust = Trust::load(ws)?.ok_or_else(super::malformed)?;
        let previous = trust::current(ws)?;
        let roster = trust::verify_chain(ws, &previous, Some(&trust), None)?;
        let declared = ws.signing_declaration()?.ok_or_else(super::malformed)?;
        if roster != self.roster || roster.signers != declared.signers {
            return Err(fail(
                "Signing authority changed during enrollment. Review with safix trust first.",
            ));
        }
        let delta = differences(ws, &roster, &declared.signers)?;
        let mut session = Self::snapshot(ws, self.options, roster, &mut trust)?;
        if !delta.is_empty() {
            eprintln!("safix: enrollment changes the roster:\n{delta}");
            if !confirm_access() {
                return Err(fail("Enrollment not approved. No recipients changed."));
            }
            let author = self.author(ws)?;
            session.roster.serial = self
                .roster
                .serial
                .checked_add(1)
                .ok_or_else(super::malformed)?;
            session.roster.parents = BTreeSet::from([super::sha256_hex(&previous)]);
            session.roster.recipients = subjects(ws)?;
            session.roster.signer = author.name().to_owned();
            let signed = session.roster.sign(author, &self.roster.signers)?;
            session.enrollment = Some((previous, signed));
        }
        Ok(session)
    }

    pub(crate) fn publish_enrollment(&self, ws: &Workspace, paths: &mut Vec<String>) -> Result<()> {
        if let Some((previous, signed)) = &self.enrollment {
            let archive = trust::archive(&super::sha256_hex(previous));
            put(ws.root(), &archive, previous)?;
            put(ws.root(), trust::CURRENT, signed)?;
            paths.extend([archive, trust::CURRENT.to_owned()]);
        }
        Ok(())
    }

    fn snapshot(
        ws: &Workspace,
        options: Options,
        roster: Roster,
        trust: &mut Trust,
    ) -> Result<Self> {
        let root = ws.vault_root();
        let files = inventory::inventory(ws)?;
        let mut orphans = Vec::new();
        for path in crate::check::files_under(root, ".safix/statements")? {
            if !path
                .strip_prefix(".safix/statements/")
                .and_then(|p| p.strip_suffix(".sig"))
                .is_some_and(|f| files.contains_key(f))
            {
                if options.pruning {
                    orphans.push(path);
                    continue;
                }
                return Err(fail(format!(
                    "Statement without a declared file: {path}. Review the removal with safix prune."
                )));
            }
        }
        let documents = Snapshot::load(ws, root, files, &roster, trust, options.allow_older)?;
        let readable = if root == ws.root() {
            None
        } else {
            Some(Snapshot::load(
                ws,
                ws.root(),
                inventory::readable(ws)?,
                &roster,
                trust,
                options.allow_older,
            )?)
        };
        Ok(Self {
            enrollment: None,
            roster,
            documents,
            readable,
            orphans,
            author: OnceLock::new(),
            options,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.documents.directory.0
    }
    pub(crate) fn readable_root(&self) -> &Path {
        self.readable
            .as_ref()
            .map_or_else(|| self.root(), |r| &r.directory.0)
    }
    pub(crate) fn path(&self, ws: &Workspace, path: &str) -> Result<PathBuf> {
        if matches!(path, ".gitignore" | ".gitattributes") {
            return crate::workspace::beneath(ws.vault_root(), path, true);
        }
        if !super::relative(path) {
            return Err(super::malformed());
        }
        crate::workspace::beneath(self.root(), path, true)
    }
    fn files(&self) -> Result<std::sync::MutexGuard<'_, Inventory>> {
        self.documents
            .files
            .lock()
            .map_err(|_| fail("Signing was interrupted. Retry the command."))
    }
    pub(crate) fn author(&self, ws: &Workspace) -> Result<&Author> {
        if self.author.get().is_none() {
            let signer = Author::local(ws.root(), ws.vault_root(), &self.roster.signers)?;
            let _ = self.author.set(signer);
        }
        self.author.get().ok_or_else(super::malformed)
    }
    pub(crate) fn changed(&self, file: &str) -> Result<bool> {
        Ok(!self
            .files()?
            .get(file)
            .ok_or_else(super::malformed)?
            .diff(self.root())?
            .is_empty())
    }
    pub(crate) fn approve(&self, ws: &Workspace, file: &str) -> Result<()> {
        let author = self.author(ws)?;
        let files = self.files()?;
        let doc = files.get(file).ok_or_else(|| {
            fail(format!(
                "No signed placement for {file}. Check the declaration."
            ))
        })?;
        super::permitted(&self.roster.signers, author.name(), Some(&doc.directory))?;
        let audience = crate::fix::file_audience(ws.audiences()?, file).ok_or_else(|| {
            crate::Error::NoAudienceForFile {
                file: file.to_owned(),
            }
        })?;
        require_known(&self.roster, file, &audience.recipients)?;
        let bytes = read(self.root(), file)?;
        let before = if let Some(data) = &bytes {
            if audience.format == crate::ciphertext::Format::Age {
                let record = age_audience::record_for(ws.placements()?, file)
                    .ok_or_else(super::malformed)?;
                let value = read(self.root(), record)?.ok_or_else(|| {
                    fail(format!(
                        "Missing signed age audience for {file}. Restore {record}."
                    ))
                })?;
                let (keys, cipher) = age_audience::recorded(
                    std::str::from_utf8(&value).map_err(|_| super::malformed())?,
                )
                .ok_or_else(super::malformed)?;
                if cipher != age_audience::ciphertext_digest(data) {
                    return Err(fail(format!(
                        "Stale age audience for {file}. Restore {record}."
                    )));
                }
                if keys == age_audience::audience_digest(&audience.recipients) {
                    return Ok(());
                }
                Vec::new()
            } else {
                crate::sops::document::recipients_of(
                    std::str::from_utf8(data).map_err(|_| super::malformed())?,
                )?
            }
        } else {
            Vec::new()
        };
        let gains: Vec<_> = audience
            .recipients
            .iter()
            .filter(|k| !before.contains(k))
            .cloned()
            .collect();
        if gains.is_empty() {
            return Ok(());
        }
        let holders = ws.recipients()?.holders_of(&gains);
        eprintln!(
            "safix: {file}: gains access: {:?} {:?}",
            holders.named, holders.orphaned
        );
        if bytes.is_none()
            && holders.orphaned.is_empty()
            && holders
                .named
                .iter()
                .all(|n| n == author.name() || doc.owners.contains(n))
        {
            return Ok(());
        }
        if !self.options.unattended && (self.options.accept_recipients || confirm_access()) {
            return Ok(());
        }
        Err(fail(format!(
            "Review who gains access to {file}. Retry interactively or give --accept-recipients only for the list you just reviewed."
        )))
    }

    pub(crate) fn commit(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        message: &str,
        paths: &[String],
    ) -> Result<()> {
        let mut vault = self.files()?;
        let pending = self.prepare(ws, &vault, self.root(), paths)?;
        let mut readable = self
            .readable
            .as_ref()
            .map(|r| r.files.lock().map_err(|_| super::malformed()))
            .transpose()?;
        let moved = if let Some(files) = &readable {
            self.prepare(ws, files, self.readable_root(), paths)?
        } else {
            Changes::default()
        };
        if crate::scratch::interrupted().is_some() {
            return Err(fail("Signing was interrupted. Retry the command."));
        }
        pending.publish(
            ws,
            ws.vault_root(),
            self.root(),
            &mut vault,
            progress,
            message,
        )?;
        if let Some(files) = &mut readable {
            moved.publish(
                ws,
                ws.root(),
                self.readable_root(),
                files,
                progress,
                message,
            )?;
        }
        Ok(())
    }

    fn prepare(
        &self,
        ws: &Workspace,
        files: &Inventory,
        root: &Path,
        paths: &[String],
    ) -> Result<Changes> {
        let mut changes = Changes::default();
        for (path, doc) in files {
            if !paths.is_empty() && !paths.iter().any(|p| doc.paths.contains(p)) {
                continue;
            }
            let diff = doc.diff(root)?;
            if diff.is_empty() {
                continue;
            }
            let author = self.author(ws)?;
            super::permitted(&self.roster.signers, author.name(), Some(&doc.directory))?;
            let parents: Vec<_> = doc.statement.as_deref().into_iter().collect();
            let next = doc.signed(root, path, &self.roster, author, &parents)?;
            changes.prepared.insert(path.clone(), next);
            changes.changed.extend(diff);
        }
        Ok(changes)
    }
}

#[derive(Default)]
struct Changes {
    prepared: BTreeMap<String, Option<Vec<u8>>>,
    changed: BTreeSet<String>,
}

impl Changes {
    fn publish(
        self,
        ws: &Workspace,
        root: &Path,
        source: &Path,
        files: &mut Inventory,
        progress: &dyn Progress,
        message: &str,
    ) -> Result<()> {
        let Self {
            prepared,
            mut changed,
        } = self;
        if changed.is_empty() {
            return Ok(());
        }
        for member in &changed {
            if let Some(bytes) = read(source, member)? {
                put(root, member, &bytes)?;
            } else {
                remove(root, member)?;
            }
        }
        let _lock = trust::lock(ws)?;
        let mut local = Trust::load(ws)?;
        let branch = trust::branch(ws, root)?;
        for (path, next) in prepared {
            let at = statement_path(&path);
            if let Some(bytes) = &next {
                put(root, &at, bytes)?;
                if let Some(trust) = &mut local {
                    trust.observe(
                        &branch,
                        &path,
                        super::Statement::parse(bytes)?.serial,
                        0,
                        true,
                    )?;
                }
            } else {
                remove(root, &at)?;
            }
            changed.insert(at);
            files.get_mut(&path).ok_or_else(super::malformed)?.statement = next;
        }
        let identity = ws.git().author_identity(ws.root())?;
        crate::git::commit_written_files(
            ws.git(),
            root,
            progress,
            message,
            &changed.into_iter().collect::<Vec<_>>(),
            Some(&identity),
        )?;
        if let Some(trust) = local {
            trust.save(ws)?;
        }
        Ok(())
    }
}

fn confirm_access() -> bool {
    use std::io::{BufRead as _, Write as _};
    let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return false;
    };
    let mut response = String::new();
    write!(tty, "Allow this change? [y/N] ").is_ok()
        && std::io::BufReader::new(tty)
            .read_line(&mut response)
            .is_ok()
        && matches!(response.trim(), "y" | "yes")
}
