//! The working paths contain verified copies, not another read of the checkout.
use super::{
    Author, BTreeMap, BTreeSet, Deserialize, Path, Result, Roster, Signers, Statement, Workspace,
    fail,
    history::{Lineage, Node, STATEMENTS, Scene, Version},
    holders::{Access, Holders},
    inventory::{self, Document, Inventory, Layout, put, remove},
    read, ssh, statement_path,
    trust::{self, Line, Subject, Trust},
};
use crate::age_audience;
use crate::progress::Progress;
use crate::terminal::{ask, say};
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
    for name in ws.governed_files()?.recovery_keys.keys() {
        let keys = subjects.remove(name).unwrap_or_default();
        subjects.insert(format!("recovery:{name}"), keys);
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
    let none = BTreeSet::new();
    for name in roster
        .recipients
        .keys()
        .chain(current.keys())
        .collect::<BTreeSet<_>>()
    {
        let before = roster.recipients.get(name);
        let after = current.get(name);
        if before == after {
            continue;
        }
        let (what, item) = match name.split_once(':') {
            Some(("group", group)) => (format!("group {}", group.escape_debug()), "member"),
            Some(("recovery", key)) => (format!("recovery key {}", key.escape_debug()), "key"),
            _ => (name.escape_debug().to_string(), "key"),
        };
        match (before, after) {
            (None, Some(_)) => {
                let _ = writeln!(report, "  {what} is added");
            }
            (Some(_), None) => {
                let _ = writeln!(report, "  {what} is removed");
            }
            _ => {
                let _ = writeln!(report, "  {what} changes");
            }
        }
        let (before, after) = (before.unwrap_or(&none), after.unwrap_or(&none));
        for (verb, values) in [
            ("gains", after.difference(before)),
            ("loses", before.difference(after)),
        ] {
            for value in values {
                let _ = writeln!(report, "    {verb} {item} {}", value.escape_debug());
            }
        }
    }
    let render = |s: &super::Signer| -> Result<String> {
        Ok(format!(
            "{} for {}",
            super::fingerprint(&s.key)?,
            super::commands::reach(s)
        ))
    };
    for name in roster
        .signers
        .keys()
        .chain(declared.keys())
        .collect::<BTreeSet<_>>()
    {
        let what = name.escape_debug();
        match (roster.signers.get(name), declared.get(name)) {
            (before, after) if before == after => {}
            (Some(before), Some(after)) => {
                let _ = writeln!(
                    report,
                    "  signer {what} changes\n    from {}\n    to {}",
                    render(before)?,
                    render(after)?
                );
            }
            (Some(before), None) => {
                let _ = writeln!(
                    report,
                    "  signer {what} is removed\n    was {}",
                    render(before)?
                );
            }
            (_, Some(after)) => {
                let _ = writeln!(report, "  signer {what} is added\n    {}", render(after)?);
            }
            _ => {}
        }
    }
    Ok(report)
}

/// Which documents an invocation requires.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Verify every file and reject statements outside the inventory.
    #[default]
    All,
    /// Collect obsolete statements for a confirmed prune.
    Prune,
    /// Authenticate only the requested documents, on first use.
    OnDemand,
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
    /// How much of the repository the command inspects.
    pub scope: Scope,
}

/// One value about to be written.
#[derive(Clone, Copy)]
pub(crate) struct Write<'a> {
    /// The document it goes into.
    pub file: &'a str,
    /// The entry, as a statement names it, unless only the file's readers
    /// change or everyone may read the value.
    pub entry: Option<&'a str>,
}

impl<'a> From<&'a crate::model::Placement> for Write<'a> {
    fn from(placement: &'a crate::model::Placement) -> Self {
        Self {
            file: &placement.file,
            entry: placement
                .public
                .is_none()
                .then_some(placement.definition_record.as_str()),
        }
    }
}

/// The keys that belong to anyone but the author. Who owns an entry comes from
/// the unsigned declarations, so it does not count.
fn others<'a>(
    ws: &Workspace,
    author: &Author,
    keys: impl IntoIterator<Item = &'a String>,
) -> Result<Vec<String>> {
    let recipients = ws.recipients()?;
    Ok(keys
        .into_iter()
        .filter(|key| {
            let holders = recipients.holders_of(std::slice::from_ref(key));
            holders.named.is_empty() || holders.named.iter().any(|name| name != author.name())
        })
        .cloned()
        .collect())
}

/// Ask whether to sign a value read from a file that anyone who can push to a
/// repository can replace.
pub(crate) fn admit_foreign(path: &Path, entry: &str) -> Result<()> {
    let shown = format!(
        "{entry} would take the value in {}.\nThat file is in a repository others can push to. Encrypting it needs only public keys, so nothing says who wrote this value.",
        path.display()
    );
    say!("{shown}");
    match ask(
        &format!("{shown}\n"),
        "Have you checked where it came from? Yes signs it as genuine. [y/N] ",
    ) {
        Some(true) => Ok(()),
        Some(false) => Err(fail("Not approved. The value was not taken.")),
        None => Err(fail(
            "A value from a file inside a repository needs a signer at a terminal. Run this command in one.",
        )),
    }
}

/// What an approval does about readers a file would lose.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Losses {
    /// The command does not change them.
    Ignore,
    /// Say who they are.
    Show,
    /// Say who they are, and ask if nothing else does.
    Ask,
}

pub(crate) struct Session {
    pub(crate) roster: Roster,
    documents: Snapshot,
    readable: Option<Snapshot>,
    pub(crate) orphans: Vec<String>,
    author: OnceLock<Author>,
    pub(crate) options: Options,
    enrollment: Option<(Vec<u8>, Vec<u8>)>,
    pub(super) persist: bool,
    pub(super) declarations: Mutex<super::declarations::Snapshot>,
    /// A roster change shown with the next approval rather than on its own.
    unanswered: Mutex<Option<String>>,
}

struct Snapshot {
    files: Mutex<Inventory>,
    directory: ssh::Directory,
    layout: Layout,
    line: Line,
    lineage: Lineage,
    /// The commit this branch left the shared one at.
    fork: OnceLock<Option<String>>,
}

impl Snapshot {
    fn new(ws: &Workspace, root: &Path, files: Inventory) -> Result<Self> {
        let layout = Layout::of(&files)?;
        trust::warn_if_shallow(ws, root)?;
        Ok(Self {
            files: Mutex::new(files),
            layout,
            line: trust::line(ws, root)?,
            lineage: Lineage::at(STATEMENTS, trust::head(ws, root)?),
            directory: ssh::Directory::new()?,
            fork: OnceLock::new(),
        })
    }

    fn load(
        &self,
        ws: &Workspace,
        root: &Path,
        session: &Session,
        trust: &mut Trust,
        member: Option<&str>,
    ) -> Result<()> {
        let mut files = self.files.lock().map_err(|_| super::malformed())?;
        let mut verify = |path: &str, doc: &mut Document| -> Result<()> {
            if doc.loaded {
                return Ok(());
            }
            doc.load(
                root,
                path,
                &session.roster,
                &self.directory.0,
                trust,
                &self.layout,
            )?;
            let placed = root == ws.vault_root();
            if placed || doc.statement.is_some() {
                let names = placed.then(|| doc.names());
                doc.admitted = trust.observe(
                    Scene {
                        ws,
                        root,
                        roster: &session.roster,
                    },
                    &self.lineage,
                    &self.line,
                    Subject {
                        path,
                        directory: &doc.directory,
                        bytes: doc.statement.as_deref(),
                        entries: names.as_ref(),
                    },
                    session.options.allow_older,
                )?;
            }
            doc.loaded = true;
            Ok(())
        };
        if let Some(path) = member {
            verify(path, files.get_mut(path).ok_or_else(super::malformed)?)?;
        } else {
            for (path, doc) in &mut *files {
                verify(path, doc)?;
            }
        }
        Ok(())
    }

    /// The versions the next statement for this file replaces.
    fn parents(&self, scene: Scene<'_>, path: &str, doc: &Document) -> Result<Vec<Version>> {
        let current = doc
            .statement
            .as_deref()
            .map(|bytes| {
                let node = self.lineage.read(bytes)?;
                let digest = super::sha256_hex(bytes);
                let serial = node.serial;
                Ok::<_, crate::Error>((Version { serial, digest }, node))
            })
            .transpose()?;
        if let Some((now, node)) = &current
            && !doc.admitted
        {
            let mut parents = vec![now.clone()];
            parents.extend(self.fork_version(scene, now, node)?);
            return Ok(parents);
        }
        let mut known: Vec<_> = current.into_iter().map(|(now, _)| now).collect();
        if let Some(trust) = Trust::load(scene.ws)? {
            known.extend(trust.known(&self.line, path).cloned());
        }
        self.lineage.tips(scene, path, &doc.directory, known)
    }

    /// The version this branch started from, when more than one write lies
    /// between. Naming it as well keeps the line provable after the branch's
    /// commits are squashed into one and the versions between are gone.
    fn fork_version(
        &self,
        scene: Scene<'_>,
        now: &Version,
        node: &Node,
    ) -> Result<Option<Version>> {
        let fork = self
            .fork
            .get_or_init(|| trust::fork(scene.ws, scene.root, self.lineage.head()));
        let Some(bytes) = fork.as_ref().and_then(|commit| {
            let at = format!("{commit}:{}", statement_path(&node.path));
            trust::git(scene.ws, scene.root, &["cat-file", "blob", &at]).ok()
        }) else {
            return Ok(None);
        };
        let Ok(base) = Statement::parse(&bytes) else {
            return Ok(None);
        };
        let base = Version::of(&base, &bytes);
        let link = base != *now && self.lineage.builds_on(scene, node, &base)? == Some(true);
        Ok(link.then_some(base))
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
        // A verified but not yet committed version may still be rolled back by recovery.
        let remember = pins.is_none() && crate::service_rotation::edit_notice(ws)?.is_none();
        let bytes = trust::current(ws)?;
        let mut trust = local.unwrap_or_default();
        let roster = trust.accept(ws, &bytes, pins.as_deref(), options.allow_older)?;
        let changes = differences(ws, &roster, &declared.signers)?;
        if !changes.is_empty() {
            return Err(fail(format!(
                "The trusted roster differs from the declarations:\n{changes}Review with safix sign --roster."
            )));
        }
        let session = Self::snapshot(ws, options, roster, &mut trust, pins.is_none())?;
        if remember && crate::service_rotation::edit_notice(ws)?.is_none() {
            trust.save(ws)?;
        }
        Ok(Some(session))
    }

    pub(crate) fn sign_removal(&self, ws: &Workspace, proposed: &Workspace) -> Result<()> {
        use std::fmt::Write as _;
        if self.options.unattended || !self.persist {
            return Err(fail("Removing a person requires a signer at a terminal."));
        }
        let author = self.author(ws)?;
        let previous = trust::current(ws)?;
        if Roster::parse(&previous)? != self.roster {
            return Err(fail("The roster changed during review. Start again."));
        }
        let hash = super::sha256_hex(&previous);
        let signers = proposed
            .signing_declaration()?
            .ok_or_else(super::malformed)?
            .signers;
        super::permitted(&signers, author.name(), None)?;
        let mut readers = differences(proposed, &self.roster, &signers)?;
        let roster = Roster {
            version: 1,
            repository: self.roster.repository.clone(),
            serial: self
                .roster
                .serial
                .checked_add(1)
                .ok_or_else(super::malformed)?,
            parents: BTreeSet::from([hash.clone()]),
            signers,
            recipients: subjects(proposed)?,
            signer: author.name().to_owned(),
        };
        let next = inventory::inventory(proposed)?;
        for (path, doc) in &next {
            let names = doc.names().into_iter().collect::<Vec<_>>().join(", ");
            if let Some(audience) = crate::fix::file_audience(proposed.audiences()?, path) {
                require_known(&roster, path, &audience.recipients)?;
                let holders = proposed.recipients()?.holders_of(&audience.recipients);
                let _ = writeln!(readers, "  {path} ({names}): {}", holders.named.join(", "));
            }
        }
        self.review_removal(proposed, &roster, author, &readers)?;
        let bytes = roster.sign(author, &self.roster.signers)?;
        put(proposed.root(), &trust::archive(&hash), &previous)?;
        put(proposed.root(), trust::CURRENT, &bytes)?;
        let scene = Scene {
            ws,
            root: ws.vault_root(),
            roster: &self.roster,
        };
        let old = self.files()?;
        for (path, doc) in old.iter() {
            if !doc.loaded || doc.admitted {
                return Err(fail(format!("Verify {path} before removing access.")));
            }
            if !next.contains_key(path) {
                remove(proposed.vault_root(), &statement_path(path))?;
            }
        }
        for (path, doc) in &next {
            let parents = self
                .documents
                .parents(scene, path, old.get(path).unwrap_or(doc))?;
            if let Some(bytes) =
                doc.signed(proposed.vault_root(), path, &roster, author, &parents)?
            {
                put(proposed.vault_root(), &statement_path(path), &bytes)?;
            } else {
                remove(proposed.vault_root(), &statement_path(path))?;
            }
        }
        Ok(())
    }

    pub(crate) fn roster_author(&self, ws: &Workspace) -> Result<()> {
        let author = self.author(ws)?;
        super::permitted(&self.roster.signers, author.name(), None)?;
        Ok(())
    }

    /// A session over edited declarations, with the roster they imply signed
    /// but not yet published. With `rewraps`, the caller goes on to change the
    /// files, and one question covers both.
    pub(crate) fn enrolling(&self, ws: &Workspace, rewraps: bool) -> Result<Self> {
        let mut trust = Trust::load(ws)?.ok_or_else(super::malformed)?;
        let previous = trust::current(ws)?;
        let roster = trust.accept(ws, &previous, None, false)?;
        let declared = ws.signing_declaration()?.ok_or_else(super::malformed)?;
        if roster != self.roster || roster.signers != declared.signers {
            return Err(fail(
                "Signing authority changed during enrollment. Review with safix trust first.",
            ));
        }
        let delta = differences(ws, &roster, &declared.signers)?;
        let mut session = Self::snapshot(ws, self.options, roster, &mut trust, self.persist)?;
        if !delta.is_empty() {
            let shown = format!("This edit changes who can be given access:\n{delta}");
            if rewraps {
                session.unanswered = Mutex::new(Some(shown));
            } else {
                say!("{}", shown.trim_end());
                if !self.options.accept_recipients
                    && ask(
                        &shown,
                        "Allow this? Yes commits the edit and signs the new roster. No file changes yet. [y/N] ",
                    ) != Some(true)
                {
                    return Err(fail(
                        "The roster was not approved. Review the recipient changes before retrying with --accept-recipients.",
                    ));
                }
            }
            let author = self.author(ws)?;
            session.roster.serial = self
                .roster
                .serial
                .checked_add(1)
                .ok_or_else(super::malformed)?;
            session.roster.parents = BTreeSet::from([super::sha256_hex(&previous)]);
            session.roster.recipients = subjects(ws)?;
            author.name().clone_into(&mut session.roster.signer);
            let signed = session.roster.sign(author, &self.roster.signers)?;
            session.enrollment = Some((previous, signed));
        }
        Ok(session)
    }

    pub(crate) fn publish_enrollment(&self, ws: &Workspace, paths: &mut Vec<String>) -> Result<()> {
        if self
            .unanswered
            .lock()
            .map_err(|_| super::malformed())?
            .is_some()
        {
            return Err(fail(
                "The roster change was not reviewed. Retry the command.",
            ));
        }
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
        persist: bool,
    ) -> Result<Self> {
        let root = ws.vault_root();
        let files = inventory::inventory(ws)?;
        let mut orphans = Vec::new();
        if options.scope != Scope::OnDemand {
            for path in crate::check::files_under(root, ".safix/statements")? {
                if !path
                    .strip_prefix(".safix/statements/")
                    .and_then(|p| p.strip_suffix(".sig"))
                    .is_some_and(|f| files.contains_key(f))
                {
                    if options.scope == Scope::Prune {
                        orphans.push(path);
                        continue;
                    }
                    return Err(fail(format!(
                        "Statement without a declared file: {path}. Review the removal with safix prune."
                    )));
                }
            }
        }
        let documents = Snapshot::new(ws, root, files)?;
        let readable = if root == ws.root() {
            None
        } else {
            Some(Snapshot::new(ws, ws.root(), inventory::readable(ws)?)?)
        };
        let session = Self {
            declarations: Mutex::new(super::declarations::Snapshot::load(
                ws,
                &roster,
                trust,
                options.allow_older,
            )?),
            roster,
            documents,
            readable,
            orphans,
            author: OnceLock::new(),
            options,
            persist,
            enrollment: None,
            unanswered: Mutex::new(None),
        };
        if options.scope != Scope::OnDemand {
            session.documents.load(ws, root, &session, trust, None)?;
            if let Some(readable) = &session.readable {
                readable.load(ws, ws.root(), &session, trust, None)?;
            }
        }
        Ok(session)
    }

    fn ensure(&self, ws: &Workspace, member: &str) -> Result<()> {
        let Some(path) = self.documents.layout.members.get(member) else {
            return Ok(());
        };
        if self.files()?.get(path).is_some_and(|doc| doc.loaded) {
            return Ok(());
        }
        let _lock = self.persist.then(|| trust::lock(ws)).transpose()?;
        let remember = self.persist && crate::service_rotation::edit_notice(ws)?.is_none();
        let bytes = trust::current(ws)?;
        let local = Trust::load(ws)?;
        // SAFIX_TRUSTED_ROSTER pins the chain. What this clone has seen
        // still decides what is old, and is not changed by such a run.
        let (mut trust, roster) = if self.persist {
            let mut local = local.ok_or_else(super::malformed)?;
            let (roster, _) = local.revalidate(ws, &bytes, None, self.options.allow_older)?;
            (local, roster)
        } else {
            let mut local = local.unwrap_or_default();
            local.activate(&super::sha256_hex(&bytes));
            (local, Roster::parse(&bytes)?)
        };
        if roster != self.roster {
            return Err(fail(
                "Trust changed while reading files. Review safix trust --show and retry.",
            ));
        }
        self.documents
            .load(ws, ws.vault_root(), self, &mut trust, Some(path))?;
        if remember && crate::service_rotation::edit_notice(ws)?.is_none() {
            trust.save(ws)?;
        }
        Ok(())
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
        self.ensure(ws, path)?;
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
    /// Have the signer approve who gains access to any of `writes`, in one
    /// question however many there are.
    pub(crate) fn approve(
        &self,
        ws: &Workspace,
        writes: &[Write<'_>],
        losses: Losses,
    ) -> Result<()> {
        self.approve_changes(ws, writes, losses, "")
    }

    pub(super) fn approve_changes(
        &self,
        ws: &Workspace,
        writes: &[Write<'_>],
        losses: Losses,
        rules: &str,
    ) -> Result<()> {
        for write in writes {
            self.ensure(ws, write.file)?;
        }
        let author = self.author(ws)?;
        let mut inventory = self.files()?;
        let mut access = Access::default();
        for write in writes {
            let doc = inventory.get(write.file).ok_or_else(|| {
                fail(format!(
                    "No signed placement for {}. Check the declaration.",
                    write.file
                ))
            })?;
            self.changed_access(ws, *write, author, doc, losses, &mut access)?;
        }
        let roster = self
            .unanswered
            .lock()
            .map_err(|_| super::malformed())?
            .clone();
        let mut shown = roster.clone().unwrap_or_default();
        if !access.is_empty() {
            shown.push_str(&access.show(&Holders::declared(ws)?));
        }
        if !shown.is_empty() {
            say!("{}", shown.trim_end());
        }
        let grants = access.grants() || roster.is_some();
        if !rules.is_empty() {
            super::declarations::confirm_changes(rules, &shown)?;
        } else if grants || (losses == Losses::Ask && !access.is_empty()) {
            self.consent(&shown, grants)?;
        }
        *self.unanswered.lock().map_err(|_| super::malformed())? = None;
        for write in writes {
            if let Some(doc) = inventory.get_mut(write.file) {
                doc.approved = true;
                doc.admits.extend(write.entry.map(str::to_owned));
            }
        }
        Ok(())
    }

    fn consent(&self, shown: &str, grants: bool) -> Result<()> {
        const QUESTION: &str = "Approve these access changes and sign the result? [y/N] ";
        if grants && self.options.unattended {
            return Err(fail(
                "An unattended run does not give access. Run safix fix in a terminal and review the list above.",
            ));
        }
        if grants && self.options.accept_recipients {
            return Ok(());
        }
        match ask(shown, QUESTION) {
            Some(true) => Ok(()),
            Some(false) => Err(fail("Not approved. Nothing was written or signed.")),
            None if grants => Err(fail(
                "Review the complete list above. Run this in a terminal to answer, or put --accept-recipients after safix if you approve exactly that list.",
            )),
            None => Err(fail(
                "Review the complete list above, then run this in a terminal or with --yes.",
            )),
        }
    }

    fn changed_access(
        &self,
        ws: &Workspace,
        write: Write<'_>,
        author: &Author,
        doc: &Document,
        losses: Losses,
        access: &mut Access,
    ) -> Result<()> {
        let file = write.file;
        super::permitted(&self.roster.signers, author.name(), Some(&doc.directory))?;
        let audience = crate::fix::file_audience(ws.audiences()?, file).ok_or_else(|| {
            crate::Error::NoAudienceForFile {
                file: file.to_owned(),
            }
        })?;
        let declared = &audience.recipients;
        require_known(&self.roster, file, declared)?;
        let data = read(self.root(), file)?;
        let before = match &data {
            Some(bytes) if audience.format != crate::ciphertext::Format::Age => {
                crate::sops::document::recipients_of(
                    std::str::from_utf8(bytes).map_err(|_| super::malformed())?,
                )?
            }
            _ => Vec::new(),
        };
        // The file's readers are who a value new to it reaches, however long
        // they have read the rest.
        if let Some(id) = write.entry
            && !doc.admits.contains(id)
            && !doc.names_entry(id)?
        {
            let readers: BTreeSet<&String> = declared.iter().chain(&before).collect();
            let others = others(ws, author, readers)?;
            let names = doc
                .entries
                .get(id)
                .map(|entry| {
                    entry
                        .names
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" and ")
                })
                .unwrap_or_default();
            access.gain(&format!("{names}, new in {file}"), &others, false);
        }
        let Some(data) = data else {
            if write.entry.is_none() && !doc.approved {
                access.gain(file, &others(ws, author, declared)?, false);
            }
            return Ok(());
        };
        if doc.approved {
            return Ok(());
        }
        if audience.format == crate::ciphertext::Format::Age {
            let record =
                age_audience::record_for(ws.placements()?, file).ok_or_else(super::malformed)?;
            let value = read(self.root(), record)?.ok_or_else(|| {
                fail(format!(
                    "Missing signed age audience for {file}. Restore {record}."
                ))
            })?;
            let (keys, cipher) = age_audience::recorded(
                std::str::from_utf8(&value).map_err(|_| super::malformed())?,
            )
            .ok_or_else(super::malformed)?;
            if cipher != age_audience::ciphertext_digest(&data) {
                return Err(fail(format!(
                    "Stale age audience for {file}. Restore {record}."
                )));
            }
            if keys != age_audience::audience_digest(declared) {
                access.gain(file, declared, true);
            }
            return Ok(());
        }
        let beyond = |keys: &[String], others: &[String]| -> Vec<String> {
            keys.iter()
                .filter(|key| !others.contains(key))
                .cloned()
                .collect()
        };
        access.gain(file, &beyond(declared, &before), false);
        if losses != Losses::Ignore {
            access.lose(file, &beyond(&before, declared));
        }
        Ok(())
    }

    /// Refuse to sign an entry into a file whose readers no signer was shown.
    fn require_admitted(
        ws: &Workspace,
        author: &Author,
        file: &str,
        doc: &Document,
        next: &[u8],
    ) -> Result<()> {
        for id in Statement::parse(next)?.entries {
            if doc.admits.contains(&id)
                || doc.names_entry(&id)?
                || doc.entries.get(&id).is_none_or(|e| e.public.is_some())
            {
                continue;
            }
            let audience =
                crate::fix::file_audience(ws.audiences()?, file).ok_or_else(super::malformed)?;
            if !others(ws, author, &audience.recipients)?.is_empty() {
                return Err(fail(format!(
                    "{file} would hold an entry whose readers were not reviewed ({id}). Set that entry with safix set first."
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn commit(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        message: &str,
        paths: &[String],
    ) -> Result<()> {
        self.commit_with(ws, progress, message, paths, &[], &[])
    }

    /// Commit `paths`, or every changed file when there are none, with other
    /// files already written in the vault and in the declaration repository.
    pub(crate) fn commit_with(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        message: &str,
        paths: &[String],
        vault_files: &[&str],
        declaration_files: &[&str],
    ) -> Result<()> {
        let mut vault = self.files()?;
        let mut pending = self.prepare(ws, &self.documents, &vault, ws.vault_root(), paths)?;
        if self.options.scope == Scope::Prune {
            for path in paths {
                if self.documents.layout.members.contains_key(path)
                    || read(ws.vault_root(), path)?.is_some()
                {
                    return Err(fail(format!(
                        "{path} is not a removed orphan. Review with safix check."
                    )));
                }
                pending.changed.insert(path.clone());
            }
        }
        let mut readable = self
            .readable
            .as_ref()
            .map(|r| r.files.lock().map_err(|_| super::malformed()))
            .transpose()?;
        let mut moved = if let (Some(files), Some(snapshot)) = (&readable, &self.readable) {
            self.prepare(ws, snapshot, files, ws.root(), paths)?
        } else {
            Changes::default()
        };
        if crate::scratch::interrupted().is_some() {
            return Err(fail("Signing was interrupted. Retry the command."));
        }
        pending.others(ws, ws.vault_root(), vault_files)?;
        if self.readable.is_none() {
            pending.others(ws, ws.root(), declaration_files)?;
        }
        pending.publish(
            ws,
            ws.vault_root(),
            &self.documents,
            &mut vault,
            progress,
            message,
        )?;
        if let (Some(files), Some(snapshot)) = (&mut readable, &self.readable) {
            moved.others(ws, ws.root(), declaration_files)?;
            if !declaration_files.is_empty()
                && let Some(pointer) = ws.changed_gitlink()?
            {
                moved.others.insert(pointer);
            }
            moved.publish(ws, ws.root(), snapshot, files, progress, message)?;
        }
        Ok(())
    }

    pub(crate) fn rotate(
        &self,
        ws: &Workspace,
        file: &str,
        changes: &mut crate::merge::Files,
        publish: impl FnOnce(&crate::merge::Files) -> Result<()>,
    ) -> Result<()> {
        self.ensure(ws, file)?;
        let mut files = self.files()?;
        let doc = files.get(file).ok_or_else(super::malformed)?;
        for (path, bytes) in &*changes {
            if !doc.paths.contains(path) {
                return Err(super::malformed());
            }
            if let Some(value) = bytes {
                put(self.root(), path, value)?;
            } else {
                remove(self.root(), path)?;
            }
        }
        let mut signed = self.prepare(
            ws,
            &self.documents,
            &files,
            ws.vault_root(),
            &[file.to_owned()],
        )?;
        if signed.changed.iter().any(|key| !changes.contains_key(key)) {
            return Err(super::malformed());
        }
        let statement = signed
            .prepared
            .remove(file)
            .flatten()
            .ok_or_else(super::malformed)?;
        let doc = files.get_mut(file).ok_or_else(super::malformed)?;
        if let Some(old) = &doc.statement
            && super::plans::ancestors::enabled(ws)?
        {
            changes.insert(
                super::plans::ancestor(&super::sha256_hex(old)),
                Some(old.clone()),
            );
        }
        let _lock = trust::lock(ws)?;
        let mut local = Trust::load(ws)?;
        if let Some(trust) = &mut local {
            trust.remember(
                &self.documents.line,
                file,
                Version::of(&Statement::parse(&statement)?, &statement),
                Some(&doc.names()),
            );
        }
        let path = statement_path(file);
        changes.insert(path.clone(), Some(statement));
        publish(changes)?;
        doc.statement = changes.remove(&path).flatten();
        doc.admitted = false;
        if let Some(trust) = local {
            trust.save(ws)?;
        }
        Ok(())
    }

    fn prepare(
        &self,
        ws: &Workspace,
        snapshot: &Snapshot,
        files: &Inventory,
        checkout: &Path,
        paths: &[String],
    ) -> Result<Changes> {
        let root = snapshot.directory.0.as_path();
        let scene = Scene {
            ws,
            root: checkout,
            roster: &self.roster,
        };
        let mut changes = Changes::default();
        for (path, doc) in files {
            if !paths.is_empty() && !paths.iter().any(|p| doc.paths.contains(p)) {
                continue;
            }
            if !doc.loaded {
                return Err(fail(format!(
                    "Cannot publish unverified file {path}. Verify the file before writing."
                )));
            }
            let mut diff = doc.diff(root)?;
            if root == self.root()
                && diff.contains(path)
                && crate::ciphertext::Format::from_path(Path::new(path))?
                    == crate::ciphertext::Format::Age
                && let Some(cipher) = read(root, path)?
                && let Some(record) = age_audience::record_for(ws.placements()?, path)
            {
                let audience = crate::fix::file_audience(ws.audiences()?, path)
                    .ok_or_else(super::malformed)?;
                let keys = age_audience::audience_digest(&audience.recipients);
                put(root, record, age_audience::line(&keys, &cipher).as_bytes())?;
                diff.insert(record.to_owned());
            }
            if diff.is_empty() {
                continue;
            }
            let author = self.author(ws)?;
            super::permitted(&self.roster.signers, author.name(), Some(&doc.directory))?;
            let parents = snapshot.parents(scene, path, doc)?;
            let next = doc.signed(root, path, &self.roster, author, &parents)?;
            if root == self.root()
                && let Some(next) = &next
            {
                Self::require_admitted(ws, author, path, doc, next)?;
            }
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
    /// Paths already in the checkout, committed with the rest.
    others: BTreeSet<String>,
}

impl Changes {
    fn others(&mut self, ws: &Workspace, root: &Path, files: &[&str]) -> Result<()> {
        for file in files {
            if trust::changed(ws, root, file)? {
                self.others.insert((*file).to_owned());
            }
        }
        Ok(())
    }

    fn publish(
        self,
        ws: &Workspace,
        root: &Path,
        snapshot: &Snapshot,
        files: &mut Inventory,
        progress: &dyn Progress,
        message: &str,
    ) -> Result<()> {
        let Self {
            prepared,
            mut changed,
            others,
        } = self;
        if changed.is_empty() && others.is_empty() {
            return Ok(());
        }
        let source = snapshot.directory.0.as_path();
        for member in &changed {
            if let Some(bytes) = read(source, member)? {
                put(root, member, &bytes)?;
            } else {
                remove(root, member)?;
            }
        }
        let _lock = trust::lock(ws)?;
        let mut local = Trust::load(ws)?;
        let retain = !prepared.is_empty() && super::plans::ancestors::enabled(ws)?;
        for (path, next) in prepared {
            let at = statement_path(&path);
            let doc = files.get_mut(&path).ok_or_else(super::malformed)?;
            if let Some(bytes) = &next {
                if retain
                    && let Some(old) = &doc.statement
                    && Statement::parse(old).is_ok()
                {
                    changed.insert(super::plans::retain(root, old)?);
                }
                put(root, &at, bytes)?;
                if let Some(trust) = &mut local {
                    trust.remember(
                        &snapshot.line,
                        &path,
                        Version::of(&Statement::parse(bytes)?, bytes),
                        (root == ws.vault_root()).then(|| doc.names()).as_ref(),
                    );
                }
            } else {
                remove(root, &at)?;
            }
            changed.insert(at);
            doc.statement = next;
            doc.admitted = false;
        }
        changed.extend(others);
        if ws.staged {
            return Ok(());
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
