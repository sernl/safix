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
    use std::fmt::Write as _;
    let mut report = String::new();
    let current = subjects(ws)?;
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
}

pub(crate) struct Session {
    pub(super) roster: Roster,
    files: Mutex<Inventory>,
    directory: ssh::Directory,
    author: OnceLock<Author>,
    pub(crate) options: Options,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    pub(crate) fn open(ws: &Workspace, options: Options) -> Result<Option<Self>> {
        let local = Trust::load(ws)?;
        let pins = trust::ci()?;
        let Some(declared) = ws.signing_declaration()? else {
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
        let root = ws.vault_root();
        let branch = trust::branch(ws, root)?;
        let shallow = trust::shallow(ws, root)?;
        let mut trust = local.unwrap_or_default();
        trust.advance(&roster, &bytes);
        let directory = ssh::Directory::new()?;
        let mut files = inventory::inventory(ws)?;
        for (path, doc) in &mut files {
            let serial = doc.load(ws, path, &roster, &directory.0)?;
            let highest = if shallow {
                0
            } else {
                doc.history(ws, path, &roster)?
            };
            trust.observe(&branch, path, serial, highest, options.allow_older)?;
        }
        for path in crate::check::files_under(root, ".safix/statements")? {
            if !path
                .strip_prefix(".safix/statements/")
                .and_then(|p| p.strip_suffix(".sig"))
                .is_some_and(|f| files.contains_key(f))
            {
                return Err(fail(format!(
                    "Statement without a declared file: {path}. Review the removal with safix prune."
                )));
            }
        }
        if pins.is_none() {
            trust.save(ws)?;
        }
        Ok(Some(Self {
            roster,
            files: Mutex::new(files),
            directory,
            author: OnceLock::new(),
            options,
        }))
    }

    pub(crate) fn root(&self) -> &Path {
        &self.directory.0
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
        self.files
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
        if !self.options.unattended {
            if self.options.accept_recipients {
                return Ok(());
            }
            if let Ok(mut tty) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
            {
                use std::io::{BufRead as _, Write as _};
                let mut response = String::new();
                if write!(tty, "Allow this change? [y/N] ").is_ok()
                    && std::io::BufReader::new(tty)
                        .read_line(&mut response)
                        .is_ok()
                    && matches!(response.trim(), "y" | "yes")
                {
                    return Ok(());
                }
            }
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
        let mut files = self.files()?;
        let author = self.author(ws)?;
        let mut prepared = BTreeMap::new();
        let mut changed = BTreeSet::new();
        for (path, doc) in &*files {
            if !paths.is_empty() && !paths.iter().any(|p| doc.paths.contains(p)) {
                continue;
            }
            let diff = doc.diff(self.root())?;
            if diff.is_empty() {
                continue;
            }
            let parents: Vec<_> = doc.statement.as_deref().into_iter().collect();
            let next = doc.signed(self.root(), path, &self.roster, author, &parents)?;
            prepared.insert(path.clone(), next);
            changed.extend(diff);
        }
        if changed.is_empty() {
            return Ok(());
        }
        if crate::scratch::interrupted().is_some() {
            return Err(fail("Signing was interrupted. Retry the command."));
        }
        let root = ws.vault_root();
        for member in &changed {
            if let Some(bytes) = read(self.root(), member)? {
                put(root, member, &bytes)?;
            } else {
                remove(root, member)?;
            }
        }
        for (path, next) in prepared {
            let at = statement_path(&path);
            if let Some(bytes) = &next {
                put(root, &at, bytes)?;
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
        )
    }
}
