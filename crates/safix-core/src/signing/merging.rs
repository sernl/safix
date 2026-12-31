//! Keep the authenticated Git objects themselves until resolution has finished.
use super::{
    Author, BTreeSet, Result, Roster, Statement, Version, Workspace, fail,
    history::{Lineage, STATEMENTS, Scene},
    inventory::{Document, Inventory, inventory},
    session::{differences, subjects},
    sha256_hex, statement_path,
    trust::{self, CURRENT, Subject, Trust},
};
use crate::{
    generate::Interaction,
    merge::{Files, Index, Operation, Repo, Side},
    progress::Progress,
};

pub(crate) struct Merging {
    roster: Roster,
    author: Author,
    documents: Inventory,
    retain: bool,
    base: Files,
    ours: Files,
    theirs: Files,
    staged: Files,
    changes: Files,
}

fn require<'a>(files: &'a Files, path: &str) -> Result<Option<&'a [u8]>> {
    files.get(path).map(Option::as_deref).ok_or_else(|| {
        fail(format!(
            "Missing verified merge input for {path}. Restore the signed versions."
        ))
    })
}

fn merge_roster(
    ws: &Workspace,
    index: &Index,
    repo: &Repo<'_>,
    local: &mut Trust,
    progress: &dyn Progress,
    prompt: &mut dyn Interaction,
) -> Result<(Roster, Files)> {
    let declared = ws
        .signing_declaration()?
        .ok_or_else(super::malformed)?
        .signers;
    let Some(stages) = index.get(CURRENT).filter(|_| ws.root() == repo.root) else {
        let roster = local.accept(ws, &trust::current(ws)?, None, false)?;
        let delta = differences(ws, &roster, &declared)?;
        if !delta.is_empty() {
            return Err(fail(format!(
                "The roster differs from the declarations:\n{delta}Resolve the declarations and sign the roster before merging."
            )));
        }
        return Ok((roster, Files::new()));
    };
    let blob = |oid: Option<&str>| {
        repo.stage_blob(stages, oid)?
            .ok_or_else(|| fail("Cannot merge a removed roster. Restore signing on both sides."))
    };
    let base = blob(stages.base.as_deref())?;
    let ours = blob(stages.ours.as_deref())?;
    let theirs = blob(stages.theirs.as_deref())?;
    let left = local.accept(ws, &ours, None, false)?;
    let right = trust::Chain::load(ws, &theirs, None)?;
    let common = sha256_hex(&base);
    if !right.records.contains_key(&common)
        || !trust::Chain::load(ws, &ours, None)?
            .records
            .contains_key(&common)
    {
        return Err(fail(
            "The two rosters do not share the merge base. Restore their history.",
        ));
    }
    let right = right.tip;
    let author = Author::local(ws.root(), ws.vault_root(), &left.signers)?;
    for (name, prior) in [("ours", &left), ("theirs", &right)] {
        progress.write(&format!(
            "{name} to merged roster:\n{}",
            differences(ws, prior, &declared)?
        ));
    }
    if !prompt.confirm("Approve this merged roster? [y/N] ")? {
        return Err(fail("Roster not approved. Review the merged declarations."));
    }
    let a = sha256_hex(&ours);
    let b = sha256_hex(&theirs);
    let next = Roster {
        version: 1,
        repository: left.repository,
        serial: left
            .serial
            .max(right.serial)
            .checked_add(1)
            .ok_or_else(super::malformed)?,
        parents: BTreeSet::from([a.clone(), b.clone()]),
        signer: author.name().to_owned(),
        signers: declared,
        recipients: subjects(ws)?,
    };
    let signed = next.sign(&author, &left.signers)?;
    Roster::verify(&signed, &right.signers)?;
    Ok((
        next,
        Files::from([
            (CURRENT.to_owned(), Some(signed)),
            (trust::archive(&a), Some(ours)),
            (trust::archive(&b), Some(theirs)),
        ]),
    ))
}

fn verify_side(
    file: &str,
    doc: &Document,
    roster: &Roster,
    side: &Files,
) -> Result<Option<Statement>> {
    let Some(bytes) = require(side, &statement_path(file))? else {
        if doc
            .paths
            .iter()
            .any(|p| side.get(p).is_some_and(Option::is_some))
        {
            return Err(fail(format!(
                "Unsigned merge input for {file}. Restore its statement."
            )));
        }
        return Ok(None);
    };
    let record = Statement::verify(
        bytes,
        &roster.repository,
        &roster.signers,
        file,
        &doc.directory,
    )?;
    for member in &doc.paths {
        record.verify_bytes(member, require(side, member)?)?;
    }
    Ok(Some(record))
}

fn verify_tip(
    file: &str,
    doc: &Document,
    scene: Scene<'_>,
    side: &Files,
    lineage: &Lineage,
) -> Result<()> {
    let record = verify_side(file, doc, scene.roster, side)?;
    let bytes = require(side, &statement_path(file))?;
    let node = bytes.map(|bytes| lineage.read(bytes)).transpose()?;
    let version = record
        .zip(bytes)
        .map(|(record, bytes)| Version::of(&record, bytes));
    let passed = lineage.passed_over(
        scene,
        file,
        &doc.directory,
        version.as_ref().zip(node.as_ref()),
    )?;
    if let Some(passed) = passed {
        return Err(fail(format!(
            "One side of the merge holds a version of {file} that does not build on version {} in its own history. Restore the version that does, or review it with safix sign {file} on that branch, before merging.",
            passed.serial
        )));
    }
    Ok(())
}

impl Merging {
    pub(crate) fn outer(ws: &Workspace, repo: &Repo<'_>) -> Result<Files> {
        let index = repo.conflicts()?;
        if !index.contains_key(super::declarations::PATH) {
            return Ok(Files::new());
        }
        let mut local = Trust::load(ws)?
            .ok_or_else(|| fail("Compare fingerprints with safix trust before merging."))?;
        let roster = local.accept(ws, &trust::current(ws)?, None, false)?;
        let declared = ws.signing_declaration()?.ok_or_else(super::malformed)?;
        if !differences(ws, &roster, &declared.signers)?.is_empty() {
            return Err(fail(
                "Resolve the signed roster before merging declarations.",
            ));
        }
        let author = Author::local(ws.root(), ws.vault_root(), &roster.signers)?;
        let operation = repo.operation(&index)?;
        let signed =
            super::declarations::merge(ws, repo, &index, &operation, &roster, &author, &mut local)?;
        Ok(Files::from([(
            super::declarations::PATH.to_owned(),
            signed,
        )]))
    }

    // Git's own merge installs conflict-free changes even with --no-commit.
    pub(crate) fn preflight_pointer(
        ws: &Workspace,
        repo: &Repo<'_>,
        incoming: &str,
    ) -> Result<Option<Author>> {
        let Some(session) = super::Session::open(ws, super::Options::default())? else {
            return Ok(None);
        };
        let roster = &session.roster;
        let lineage = Lineage::at(STATEMENTS, repo.text(&["rev-parse", "--verify", incoming])?);
        let scene = Scene {
            ws,
            root: repo.root,
            roster,
        };
        let author = Author::local(ws.root(), repo.root, &roster.signers)?;
        for (file, doc) in inventory(ws)? {
            let mut side = Files::new();
            for path in doc.paths.iter().chain([&statement_path(&file)]) {
                side.insert(path.clone(), repo.at(incoming, path)?);
            }
            verify_tip(&file, &doc, scene, &side, &lineage)?;
        }
        Ok(Some(author))
    }

    pub(crate) fn open(
        ws: &Workspace,
        index: &Index,
        repo: &Repo<'_>,
        operation: &Operation,
        progress: &dyn Progress,
        prompt: &mut dyn Interaction,
        preflighted: Option<Author>,
    ) -> Result<Option<Self>> {
        let local = Trust::load(ws)?;
        if ws.signing_declaration()?.is_none() {
            if local.is_some() || trust::ci()?.is_some() {
                return Err(fail("Restore the signing declaration before merging."));
            }
            return Ok(None);
        }
        let mut local =
            local.ok_or_else(|| fail("Compare fingerprints with safix trust before merging."))?;
        let (roster, mut changes) = merge_roster(ws, index, repo, &mut local, progress, prompt)?;
        let author = match preflighted {
            Some(author) => author,
            None => Author::local(ws.root(), ws.vault_root(), &roster.signers)?,
        };
        if let Some(signed) =
            super::declarations::merge(ws, repo, index, operation, &roster, &author, &mut local)?
        {
            changes.insert(super::declarations::PATH.to_owned(), Some(signed));
        }
        let documents = inventory(ws)?;
        let line = trust::line(ws, repo.root)?;
        let history = Lineage::at(STATEMENTS, trust::head(ws, repo.root)?);
        let incoming = Lineage::at(
            STATEMENTS,
            repo.text(&["rev-parse", "--verify", operation.incoming.as_str()])?,
        );
        let scene = Scene {
            ws,
            root: repo.root,
            roster: &roster,
        };
        let common = repo.text(&["merge-base", "HEAD", &operation.incoming])?;
        let mut ours = Files::new();
        let mut theirs = Files::new();
        let mut base = Files::new();
        let mut staged = Files::new();
        for (file, doc) in &documents {
            let statement = statement_path(file);
            let touched =
                index.contains_key(&statement) || doc.paths.iter().any(|p| index.contains_key(p));
            if touched {
                super::permitted(&roster.signers, author.name(), Some(&doc.directory))?;
                if let Some(audience) = crate::fix::file_audience(ws.audiences()?, file) {
                    super::session::require_known(&roster, file, &audience.recipients)?;
                }
            }
            for member in doc.paths.iter().chain([&statement]) {
                for (side, files) in [(Side::Ours, &mut ours), (Side::Theirs, &mut theirs)] {
                    files.insert(member.clone(), repo.record(index, member, side, operation)?);
                }
                if touched {
                    let bytes = if let Some(stages) = index.get(member) {
                        repo.stage_blob(stages, stages.base.as_deref())?
                    } else {
                        repo.at(&common, member)?
                    };
                    base.insert(member.clone(), bytes);
                }
                if !index.contains_key(member) {
                    let data = repo.staged(member)?;
                    if data.as_deref() != require(&ours, member)?
                        && data.as_deref() != require(&theirs, member)?
                    {
                        return Err(fail(format!(
                            "Unverified staged version of {member}. Restore a signed side before merging."
                        )));
                    }
                    staged.insert(member.clone(), data);
                }
            }
            verify_tip(file, doc, scene, &ours, &history)?;
            local.observe(
                scene,
                &history,
                &line,
                Subject {
                    path: file,
                    directory: &doc.directory,
                    bytes: require(&ours, &statement)?,
                    entries: Some(&doc.names()),
                },
                false,
            )?;
            verify_tip(file, doc, scene, &theirs, &incoming)?;
            verify_side(file, doc, &roster, if touched { &base } else { &staged })?;
        }
        Ok(Some(Self {
            roster,
            author,
            documents,
            retain: super::plans::ancestors::enabled(ws)?,
            base,
            ours,
            theirs,
            staged,
            changes,
        }))
    }
    pub(crate) fn side(&self, path: &str, side: Side) -> Result<Option<&[u8]>> {
        require(
            match side {
                Side::Ours => &self.ours,
                Side::Theirs => &self.theirs,
            },
            path,
        )
    }
    pub(crate) fn staged(&self, path: &str) -> Result<Option<&[u8]>> {
        require(&self.staged, path)
    }
    pub(crate) fn touched(&self, path: &str) -> bool {
        self.base.contains_key(path)
    }
    pub(crate) fn versions(&self, path: &str) -> Result<[Option<&[u8]>; 3]> {
        Ok([
            require(&self.base, path)?,
            require(&self.ours, path)?,
            require(&self.theirs, path)?,
        ])
    }
    pub(crate) fn finish(self, files: &mut Files, index: &Index) -> Result<()> {
        for (file, doc) in self.documents {
            let at = statement_path(&file);
            if !index.contains_key(&at) && !doc.paths.iter().any(|p| files.contains_key(p)) {
                continue;
            }
            let parents: Vec<_> = [require(&self.ours, &at)?, require(&self.theirs, &at)?]
                .into_iter()
                .flatten()
                .collect();
            let mut next = Statement::new(&self.roster.repository, &file, &self.author, &parents)?;
            let resolved = |member: &str| {
                files
                    .get(member)
                    .or_else(|| self.staged.get(member))
                    .cloned()
                    .ok_or_else(|| fail(format!("Resolve {member} before signing the merge.")))
            };
            for member in &doc.paths {
                next.cover(member, resolved(member)?.as_deref());
            }
            next.entries = doc.held(&file, resolved)?;
            let mut named = BTreeSet::new();
            for side in [&self.ours, &self.theirs] {
                if let Some(bytes) = require(side, &at)? {
                    named.extend(Statement::parse(bytes)?.entries);
                }
            }
            if let Some(id) = next.entries.iter().find(|id| !named.contains(*id)) {
                return Err(fail(format!(
                    "The merged {file} holds an entry neither side signed ({id}). Restore the declarations of one side, then merge again."
                )));
            }
            let signed = if next.files.values().any(Option::is_some) {
                Some(next.sign(&self.author, &self.roster.signers, &doc.directory)?)
            } else {
                None
            };
            if self.retain && signed.is_some() {
                for parent in parents {
                    files.insert(
                        super::plans::ancestor(&crate::digest::sha256_hex(parent)),
                        Some(parent.to_vec()),
                    );
                }
            }
            files.insert(at, signed);
        }
        files.extend(self.changes);
        Ok(())
    }
}
