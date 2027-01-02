//! Explicit trust changes and the only route for signing unverified input.
use super::{
    Author, BTreeMap, BTreeSet, Path, Result, Roster, Statement, Version, Workspace, fail,
    fingerprint,
    history::{Lineage, STATEMENTS, Scene},
    holders::{self, Holders},
    inventory::{Document, Inventory, inventory, put},
    read,
    session::{differences, roster_delta, subjects},
    sha256_hex, statement_path,
    trust::{self, CURRENT, Trust},
};
use crate::{generate::Interaction, nix::Nix, progress::Progress};
use std::fmt::Write as _;

/// The explicit operation selected by `safix sign` or `safix trust`.
#[derive(Clone, Copy, Debug)]
pub enum Action<'a> {
    /// Start signing a clean tree.
    Adopt,
    /// Start a different repository identity after loss of the last signing key.
    NewRoster,
    /// Review and approve changed declarations.
    Roster,
    /// Review and approve effective operational rules.
    Declarations,
    /// Review and sign a single stored path.
    File(&'a str),
    /// Compare and pin the roster.
    Trust,
    /// Inspect the local pin.
    Show,
    /// Withdraw the local pin.
    Forget,
}

fn confirm_trust(shown: &str, question: &str) -> Result<()> {
    match crate::terminal::ask(shown, question) {
        Some(true) => Ok(()),
        Some(false) => Err(fail(
            "Trust was not confirmed. Compare the fingerprints before retrying.",
        )),
        None => Err(fail(
            "Changing trust requires a terminal. Review the fingerprints interactively.",
        )),
    }
}

fn confirm(prompt: &mut dyn Interaction, question: &str) -> Result<()> {
    if prompt.confirm(question)? {
        Ok(())
    } else {
        Err(fail(
            "Not confirmed. No signatures or trust records changed.",
        ))
    }
}
/// What a signer may sign, in words.
pub(super) fn reach(signer: &super::Signer) -> String {
    match &signer.directories {
        None => String::from("every directory and the roster"),
        Some(directories) => format!("only {}", listed(directories)),
    }
}

/// Everything a roster gives authority or access to. A signer or a colleague
/// can only vouch for what this shows.
pub(crate) fn describe(roster: &Roster, digest: Option<&str>) -> Result<String> {
    let mut shown = format!(
        "Repository {}\nRoster {}{}\nSigners:\n",
        roster.repository,
        roster.serial,
        digest.map_or_else(String::new, |d| format!(", digest {d}"))
    );
    for (name, signer) in &roster.signers {
        let _ = writeln!(
            shown,
            "  {name}: {} for {}",
            fingerprint(&signer.key)?,
            reach(signer)
        );
    }
    shown.push_str("Recipients, who can be given access:\n");
    for (name, keys) in &roster.recipients {
        let _ = writeln!(
            shown,
            "  {}: {}",
            name.escape_debug(),
            if keys.is_empty() {
                String::from("no key")
            } else {
                keys.iter()
                    .map(|key| key.escape_debug().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
    }
    Ok(shown)
}

fn ci_line(digest: &str) -> String {
    format!("For CI, in protected settings:\nSAFIX_TRUSTED_ROSTER={digest}\n")
}

fn clean(ws: &Workspace) -> Result<()> {
    for root in BTreeSet::from([ws.root(), ws.vault_root()]) {
        if !trust::git(
            ws,
            root,
            &["status", "--porcelain", "--untracked-files=all"],
        )?
        .is_empty()
            || ws.git().operation_in_progress(root)?.is_some()
        {
            return Err(fail(
                "Signing adoption requires a clean tree. Commit or move your pending work first.",
            ));
        }
    }
    Ok(())
}

fn listed(names: &BTreeSet<String>) -> String {
    if names.is_empty() {
        return String::from("none");
    }
    names
        .iter()
        .map(|name| name.escape_debug().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn some(report: String) -> String {
    if report.is_empty() {
        String::from("  none\n")
    } else {
        report
    }
}

/// The files whose signatures under the roster being replaced do not hold.
fn unvouched(ws: &Workspace, previous: &Roster, files: &Inventory) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for (path, doc) in files {
        let root = ws.vault_root();
        let mut present = false;
        let statement = read(root, &statement_path(path))?;
        let record = match &statement {
            Some(bytes) => trust::vouched(ws, previous, path, &doc.directory, bytes)?,
            None => None,
        };
        let mut holds = record.is_some();
        for member in &doc.paths {
            let bytes = read(root, member)?;
            present |= bytes.is_some();
            holds &= record
                .as_ref()
                .is_some_and(|r| r.verify_bytes(member, bytes.as_deref()).is_ok());
        }
        if present && !holds {
            found.push(format!(
                "WARNING: {path} does not match a signature under the previous roster. Check where it came from before you sign it.\n"
            ));
        }
    }
    Ok(found)
}

fn adoption_files(
    ws: &Workspace,
    files: &Inventory,
    progress: &dyn Progress,
) -> Result<super::ssh::Directory> {
    let directory = super::ssh::Directory::new()?;
    let holders = Holders::declared(ws)?;
    let mut missing = Vec::new();
    for (path, doc) in files {
        for member in &doc.paths {
            if let Some(bytes) = read(ws.vault_root(), member)? {
                put(&directory.0, member, &bytes)?;
            }
        }
        if doc.paths.iter().any(|m| directory.0.join(m).exists()) {
            progress.write(&format!("{path}: {}\n", listed(&doc.names())));
            let readers = holders::readers(ws, &directory.0, path, &holders)?;
            progress.write(&readers.shown);
            if readers.needs_record {
                missing.push(path.as_str());
            }
        }
    }
    if !missing.is_empty() {
        return Err(fail(format!(
            "Missing or stale .audience records for raw age files:\n  {}\nBefore enabling signing, run safix fix --yes, review and commit the result, then retry. If already signed, restore the records and ciphertext from a trusted revision.",
            missing.join("\n  ")
        )));
    }
    Ok(directory)
}

fn start(
    ws: &Workspace,
    roster: &Roster,
    previous: Option<&Roster>,
    author: &Author,
    prompt: &mut dyn Interaction,
    progress: &dyn Progress,
) -> Result<()> {
    clean(ws)?;
    let files = inventory(ws)?;
    let directory = adoption_files(ws, &files, progress)?;
    progress.write(&describe(roster, None)?);
    if let Some(previous) = previous {
        progress.write(&format!(
            "Changes from the roster this replaces, repository {}, roster {}:\n{}",
            previous.repository,
            previous.serial,
            some(roster_delta(previous, &roster.signers, &roster.recipients)?)
        ));
        for warning in unvouched(ws, previous, &files)? {
            progress.write(&warning);
        }
    }
    let parts = super::declarations::preview(ws, progress)?;
    confirm(
        prompt,
        "Sign these files, rules, signers and recipients as they are today? A file replaced before now is signed with the rest. [y/N] ",
    )?;
    let signed = roster.sign(author, &roster.signers)?;
    let declarations = super::declarations::adopt(parts, roster, author)?;
    let mut records = Vec::new();
    for (file, doc) in files {
        if let Some(statement) = doc.signed(&directory.0, &file, roster, author, &[])? {
            records.push((statement_path(&file), statement));
        }
    }
    if crate::scratch::interrupted().is_some() {
        return Err(fail("Signing interrupted. Retry adoption."));
    }
    let mut paths = Vec::new();
    for (path, bytes) in records {
        put(ws.vault_root(), &path, &bytes)?;
        paths.push(path);
    }
    put(ws.root(), CURRENT, &signed)?;
    put(ws.root(), super::declarations::PATH, &declarations)?;
    let metadata = [CURRENT.to_owned(), super::declarations::PATH.to_owned()];
    let identity = ws.git().author_identity(ws.root())?;
    let message = "feat(safix): adopt secret file signing";
    if ws.root() == ws.vault_root() {
        paths.extend(metadata);
        crate::git::commit_written_files(
            ws.git(),
            ws.root(),
            progress,
            message,
            &paths,
            Some(&identity),
        )?;
    } else {
        let mut outer = Vec::from(metadata);
        if !paths.is_empty()
            && let Some(path) = ws.portable_vault()
            && ws.git().gitlink(ws.root(), path)?.is_some()
        {
            outer.push(path.to_owned());
        }
        crate::git::commit_two_roots(
            ws.git(),
            ws.vault_root(),
            ws.root(),
            progress,
            message,
            message,
            &paths,
            &outer,
            &identity,
        )?;
        ws.record_vault_commit(progress)?;
    }
    let mut trust = Trust::default();
    trust.accept(ws, &signed, None, false)?;
    trust.declaration_commit = Some(trust::head(ws, ws.root())?);
    trust.save(ws)?;
    let digest = sha256_hex(&signed);
    progress.write(&format!(
        "Roster {}, digest {}\n{}",
        roster.serial,
        digest,
        ci_line(&digest)
    ));
    Ok(())
}

fn update(
    ws: &Workspace,
    previous: &[u8],
    roster: &Roster,
    author: &Author,
    prompt: &mut dyn Interaction,
    progress: &dyn Progress,
) -> Result<()> {
    let signers = ws
        .signing_declaration()?
        .ok_or_else(super::malformed)?
        .signers;
    let changes = differences(ws, roster, &signers)?;
    if changes.is_empty() {
        return Err(fail("The roster already matches the declarations."));
    }
    progress.write(&changes);
    let mut resign = BTreeMap::<String, Vec<String>>::new();
    for file in inventory(ws)?.into_keys() {
        if let Some(bytes) = read(ws.vault_root(), &statement_path(&file))? {
            let signer = Statement::parse(&bytes)?.signer;
            if roster.signers.get(&signer) != signers.get(&signer) {
                resign.entry(signer).or_default().push(file);
            }
        }
    }
    for (signer, files) in resign {
        progress.write(&format!("After the roster change, review these files signed by {signer}. Use safix sign <file> for each one before safix fix:\n  {}\n", files.join("\n  ")));
    }
    confirm(prompt, "Approve these changes to the roster? [y/N] ")?;
    let hash = sha256_hex(previous);
    let next = Roster {
        version: 1,
        repository: roster.repository.clone(),
        serial: roster.serial.checked_add(1).ok_or_else(super::malformed)?,
        parents: BTreeSet::from([hash.clone()]),
        signers,
        recipients: subjects(ws)?,
        signer: author.name().to_owned(),
    };
    let bytes = next.sign(author, &roster.signers)?;
    let archive = trust::archive(&hash);
    let mut paths = vec![archive.clone(), CURRENT.to_owned()];
    if let Some(declarations) = super::declarations::renew(ws, roster, &next, author)? {
        put(ws.root(), super::declarations::PATH, &declarations)?;
        paths.push(super::declarations::PATH.to_owned());
    }
    put(ws.root(), &archive, previous)?;
    put(ws.root(), CURRENT, &bytes)?;
    crate::git::commit_written_files(
        ws.git(),
        ws.root(),
        progress,
        "chore(safix): approve the signing roster",
        &paths,
        None,
    )?;
    let mut local = Trust::load(ws)?.ok_or_else(super::malformed)?;
    local.accept(ws, &bytes, None, false)?;
    local.save(ws)?;
    progress.write(&format!(
        "Roster {}, digest {}\n",
        next.serial,
        sha256_hex(&bytes)
    ));
    Ok(())
}

/// What a signer must know about one file before vouching for it.
struct Review<'a> {
    scene: Scene<'a>,
    lineage: &'a Lineage,
    file: &'a str,
    doc: &'a Document,
    /// The file and its companions, read once.
    copy: &'a Path,
    commits: Vec<trust::Commit>,
}

impl Review<'_> {
    fn blob(&self, commit: &str, member: &str) -> Option<Vec<u8>> {
        let Scene { ws, root, .. } = self.scene;
        trust::git(
            ws,
            root,
            &["cat-file", "blob", &format!("{commit}:{member}")],
        )
        .ok()
    }

    /// Where a signed version first entered this branch.
    fn introduced(&self, digest: &str) -> Option<&trust::Commit> {
        self.commits.iter().rev().find(|commit| {
            self.blob(&commit.hash, &statement_path(self.file))
                .is_some_and(|bytes| sha256_hex(&bytes) == digest)
        })
    }

    fn version(&self, digest: &str) -> Result<Option<Statement>> {
        let bytes = match self.lineage.reachable(self.scene)?.get(self.file, digest) {
            Some(past) => Some(&past.bytes),
            None => self
                .lineage
                .elsewhere(self.scene)?
                .get(self.file, digest)
                .map(|past| &past.bytes),
        };
        bytes.map(|bytes| Statement::parse(bytes)).transpose()
    }

    /// Members whose bytes are those of an earlier signed version.
    fn older(&self, newest: Option<&Statement>) -> Result<String> {
        let mut found: BTreeMap<String, (Statement, BTreeSet<&str>)> = BTreeMap::new();
        for member in &self.doc.paths {
            let Some(now) = read(self.copy, member)?.as_deref().map(sha256_hex) else {
                continue;
            };
            let holds = |record: &Statement| {
                record.files.get(member).and_then(Option::as_deref) == Some(now.as_str())
            };
            if newest.is_some_and(holds) {
                continue;
            }
            let mut last: Option<(&String, Statement)> = None;
            for history in [
                self.lineage.reachable(self.scene)?,
                self.lineage.elsewhere(self.scene)?,
            ] {
                for (digest, past) in history.of(self.file) {
                    if last
                        .as_ref()
                        .is_some_and(|(_, l)| l.serial >= past.node.serial)
                    {
                        continue;
                    }
                    let Scene { ws, roster, .. } = self.scene;
                    if let Ok(record) = Statement::parse(&past.bytes)
                        && holds(&record)
                        && trust::vouched(ws, roster, self.file, &self.doc.directory, &past.bytes)?
                            .is_some()
                    {
                        last = Some((digest, record));
                    }
                }
            }
            if let Some((digest, record)) = last {
                found
                    .entry(digest.clone())
                    .or_insert_with(|| (record, BTreeSet::new()))
                    .1
                    .insert(member);
            }
        }
        let mut shown = String::new();
        for (digest, (record, members)) in found {
            let from = match self.introduced(&digest) {
                Some(commit) => format!("commit {} of {}", commit.hash, commit.date),
                None => String::from("another branch"),
            };
            let _ = writeln!(
                shown,
                "  WARNING: signing brings back an older version of {}: serial {}, signed by {}, from {from}.",
                members.into_iter().collect::<Vec<_>>().join(", "),
                record.serial,
                record.signer
            );
        }
        Ok(shown)
    }

    fn entries(&self, newest: Option<&trust::Commit>) -> Result<String> {
        let ws = self.scene.ws;
        let mut shown = format!("  Declared entries: {}\n", listed(&self.doc.names()));
        let now = holders::stored(ws, self.file, read(self.copy, self.file)?.as_deref())?;
        let Some(now) = now else {
            shown.push_str("  Stored entries: this format does not name them.\n");
            return Ok(shown);
        };
        let _ = writeln!(shown, "  Stored entries: {}", listed(&now));
        let before = newest.and_then(|commit| self.blob(&commit.hash, self.file));
        if let Some(before) = holders::stored(ws, self.file, before.as_deref())?
            && newest.is_some()
        {
            for (what, names) in [
                ("Added", now.difference(&before).cloned().collect()),
                (
                    "Removed",
                    before.difference(&now).cloned().collect::<BTreeSet<_>>(),
                ),
            ] {
                if !names.is_empty() {
                    let _ = writeln!(
                        shown,
                        "  {what} since the last signed version: {}",
                        listed(&names)
                    );
                }
            }
        }
        Ok(shown)
    }

    fn show(&self, tips: &[Version]) -> Result<String> {
        let ws = self.scene.ws;
        let newest = tips.first();
        let commit = newest.and_then(|tip| self.introduced(&tip.digest));
        let mut shown = format!("{}\n", self.file);
        shown.push_str(&self.entries(commit)?);
        shown.push_str(&holders::readers(ws, self.copy, self.file, &Holders::declared(ws)?)?.shown);
        if tips.is_empty() {
            shown.push_str("  It was never signed in this repository.\n");
        }
        for tip in tips {
            let Some(record) = self.version(&tip.digest)? else {
                let _ = writeln!(
                    shown,
                    "  Signed version: serial {}, seen earlier in this clone and missing from its history",
                    tip.serial
                );
                continue;
            };
            let removed = if self.scene.roster.signers.contains_key(&record.signer) {
                ""
            } else {
                " (removed from the roster)"
            };
            let _ = writeln!(
                shown,
                "  Signed version: serial {}, by {}{removed}, digest {}",
                tip.serial, record.signer, tip.digest
            );
            for member in self
                .doc
                .paths
                .union(&record.files.keys().cloned().collect())
            {
                let current = read(self.copy, member)?;
                if record.verify_bytes(member, current.as_deref()).is_err() {
                    let _ = writeln!(shown, "    {member} differs from serial {}", tip.serial);
                }
            }
            shown.push_str(&self.older(Some(&record))?);
        }
        let since: Vec<_> = self
            .commits
            .iter()
            .take_while(|c| commit.is_none_or(|known| known.hash != c.hash))
            .collect();
        if tips.len() > 1 {
            shown.push_str("  These versions diverged. Signing replaces all of them.\n");
        } else if since.is_empty() {
            shown.push_str("  No commit changed it since then.\n");
        } else {
            shown.push_str("  Commits since then:\n");
            for c in since {
                let _ = writeln!(
                    shown,
                    "    {} {} {}: {}",
                    c.hash, c.date, c.author, c.subject
                );
            }
        }
        let changes = trust::changes(ws, self.scene.root, self.file, &self.doc.paths)?;
        if !changes.is_empty() {
            shown.push_str("  Not committed yet, and committed by signing:\n");
            for change in changes {
                let _ = writeln!(shown, "    {change}");
            }
        }
        Ok(shown)
    }
}

fn one(
    ws: &Workspace,
    file: &str,
    roster: &Roster,
    local: &Trust,
    author: &Author,
    prompt: &mut dyn Interaction,
    progress: &dyn Progress,
) -> Result<()> {
    let mut files = inventory(ws)?;
    let file = if files.contains_key(file) {
        file
    } else {
        ws.portable_vault()
            .and_then(|root| file.strip_prefix(root))
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(file)
    };
    let doc = files
        .remove(file)
        .ok_or_else(|| fail("Name a declared ciphertext path, relative to the document root."))?;
    crate::service_rotation::refuse_signing(ws, file)?;
    let root = ws.vault_root();
    let path = statement_path(file);
    let directory = super::ssh::Directory::new()?;
    let mut paths = vec![path.clone()];
    for member in &doc.paths {
        if let Some(bytes) = read(root, member)? {
            put(&directory.0, member, &bytes)?;
            paths.push(member.clone());
        } else if ws.git().committed_text(root, member).is_some() {
            paths.push(member.clone());
        }
    }
    let scene = Scene { ws, root, roster };
    let lineage = Lineage::at(STATEMENTS, trust::head(ws, root)?);
    let line = trust::line(ws, root)?;
    let current = match read(root, &path)? {
        Some(bytes) => match trust::vouched(ws, roster, file, &doc.directory, &bytes)? {
            Some(record) if lineage.ordered(scene, &lineage.read(&bytes)?)? => {
                Some(Version::of(&record, &bytes))
            }
            _ => None,
        },
        None => None,
    };
    let mut known: Vec<_> = local.known(&line, file).cloned().into_iter().collect();
    let mut moved = None;
    if let Some(now) = &current {
        moved = local.moved_back(&line, file, &doc.names(), Some(now));
        if line.key.is_empty() {
            known.extend(
                local
                    .superseding(scene, &lineage, file, now)?
                    .map(|(_, v)| v),
            );
        }
    }
    known.extend(current);
    let tips = lineage.tips(scene, file, &doc.directory, known)?;
    let review = Review {
        scene,
        lineage: &lineage,
        file,
        doc: &doc,
        copy: &directory.0,
        commits: trust::history(ws, root, &path, &doc.paths)?,
    };
    progress.write(&review.show(&tips)?);
    if let Some(moved) = moved {
        progress.write(&format!("  WARNING: {moved}\n"));
    }
    confirm(
        prompt,
        "Sign the file as shown? Everyone who trusts this repository will accept it as its newest version. [y/N] ",
    )?;
    let bytes = doc
        .signed(&directory.0, file, roster, author, &tips)?
        .ok_or_else(|| {
            fail("No covered files exist. Restore the file, remove its declaration, or write it again with --allow-older.")
        })?;
    if super::plans::ancestors::enabled(ws)?
        && let Some(old) = read(root, &path)?
        && tips.iter().any(|tip| tip.digest == sha256_hex(&old))
    {
        paths.push(super::plans::retain(root, &old)?);
    }
    put(root, &path, &bytes)?;
    for member in &doc.paths {
        if let Some(bytes) = read(&directory.0, member)? {
            put(root, member, &bytes)?;
        }
    }
    let identity = ws.git().author_identity(ws.root())?;
    crate::git::commit_written_files(
        ws.git(),
        root,
        progress,
        "chore(safix): sign reviewed secret file",
        &paths,
        Some(&identity),
    )?;
    if root != ws.root() {
        ws.record_vault_commit(progress)?;
    }
    Ok(())
}

fn show_trust(
    ws: &Workspace,
    anchor: Option<Trust>,
    forget: bool,
    progress: &dyn Progress,
) -> Result<()> {
    let anchor = anchor.ok_or_else(|| fail("This clone has no trust record. Run safix trust."))?;
    let trusted = anchor.trusted.as_ref().ok_or_else(super::malformed)?;
    let shown = format!(
        "Trusted in this clone:\n{}",
        describe(trusted, Some(&anchor.roster))?
    );
    progress.write(&shown);
    if forget {
        confirm_trust(&shown, "Forget trust in this clone? [y/N] ")?;
        return Trust::forget(ws);
    }
    progress.write(&ci_line(&anchor.roster));
    Ok(())
}

/// Run a signing or trust operation without exposing an unchecked workspace.
///
/// # Errors
/// Refuses missing trust, unreviewed changes, unusable signing keys or failed publication.
pub fn manage(
    nix: Nix,
    action: Action<'_>,
    progress: &dyn Progress,
    prompt: &mut dyn Interaction,
) -> Result<()> {
    let ws = Workspace::discover_roots(nix)?;
    if !matches!(action, Action::Show) {
        crate::service_rotation::require_finished_edit(&ws)?;
    }
    let _lock = trust::lock(&ws)?;
    let local = Trust::load(&ws)?;
    if matches!(action, Action::Forget | Action::Show) {
        return show_trust(&ws, local, matches!(action, Action::Forget), progress);
    }
    let declared = ws
        .signing_declaration()?
        .ok_or_else(|| fail("Declare signing and at least one signing key first."))?;
    if ws.vault_root() != ws.root() {
        progress.write(&format!(
            "Declarations: {}. File paths below are relative to the vault: {}.\n",
            ws.root().display(),
            ws.vault_root().display()
        ));
    }
    if !matches!(action, Action::Trust) {
        crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(&ws))?;
    }
    if matches!(action, Action::Adopt | Action::NewRoster) {
        if matches!(action, Action::Adopt)
            && (local.is_some() || read(ws.root(), CURRENT)?.is_some())
        {
            return Err(fail(
                "Signing was already adopted. Use safix trust or safix sign --roster.",
            ));
        }
        let author = Author::local(ws.root(), ws.vault_root(), &declared.signers)?;
        let roster = Roster {
            version: 1,
            repository: super::repository_id()?,
            serial: 1,
            parents: BTreeSet::new(),
            signers: declared.signers,
            recipients: subjects(&ws)?,
            signer: author.name().to_owned(),
        };
        let previous = match local.and_then(|t| t.trusted) {
            Some(trusted) => Some(trusted),
            None => match read(ws.root(), CURRENT)? {
                Some(bytes) => {
                    let previous = Roster::parse(&bytes).ok();
                    if previous.is_none() {
                        progress.write(
                            "The roster this replaces cannot be read, so its changes are not shown.\n",
                        );
                    }
                    previous
                }
                None => None,
            },
        };
        return start(&ws, &roster, previous.as_ref(), &author, prompt, progress);
    }
    let bytes = trust::current(&ws)?;
    if matches!(action, Action::Trust) {
        let mut anchor = Trust::default();
        let roster = anchor.accept(&ws, &bytes, None, false)?;
        let mut shown = String::new();
        if let Some(old) = local.as_ref().and_then(|t| t.trusted.as_ref()) {
            let _ = write!(
                shown,
                "Previously trusted repository {}, roster {}. Changes:\n{}",
                old.repository,
                old.serial,
                some(roster_delta(old, &roster.signers, &roster.recipients)?)
            );
        }
        shown.push_str(&describe(&roster, Some(&sha256_hex(&bytes)))?);
        progress.write(&shown);
        confirm_trust(
            &shown,
            "Compared these repository identifier, digest and fingerprints with a colleague? Trust them? [y/N] ",
        )?;
        if let Some(old) = local.filter(|a| a.repository == roster.repository) {
            anchor.branches = old.branches;
            anchor.declaration_commit = old.declaration_commit;
            anchor.placed = old.placed;
        }
        return anchor.save(&ws);
    }
    let mut anchor = local.ok_or_else(|| fail("Compare fingerprints with safix trust first."))?;
    let roster = anchor.accept(&ws, &bytes, None, false)?;
    let author = Author::local(ws.root(), ws.vault_root(), &roster.signers)?;
    if matches!(action, Action::Roster) {
        return update(&ws, &bytes, &roster, &author, prompt, progress);
    }
    if !differences(&ws, &roster, &declared.signers)?.is_empty() {
        return Err(fail(
            "Review the changed declarations with safix sign --roster first.",
        ));
    }
    if matches!(action, Action::Declarations) {
        return super::declarations::approve(&ws, &roster, &author, progress, &mut anchor);
    }
    let Action::File(file) = action else {
        return Err(super::malformed());
    };
    one(&ws, file, &roster, &anchor, &author, prompt, progress)
}
