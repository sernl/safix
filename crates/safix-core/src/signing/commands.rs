//! Explicit trust changes and the only route for signing unverified input.
use super::{
    Author, BTreeSet, Result, Roster, Workspace, fail, fingerprint,
    inventory::{inventory, put},
    read,
    session::{differences, subjects},
    sha256_hex, statement_path,
    trust::{self, CURRENT, Trust},
};
use crate::{generate::Interaction, nix::Nix, progress::Progress};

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

fn confirm_trust(question: &str) -> Result<()> {
    use std::io::{BufRead as _, Write as _};
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            fail("Changing trust requires a terminal. Review the fingerprints interactively.")
        })?;
    let mut response = String::new();
    if write!(tty, "{question}").is_ok()
        && std::io::BufReader::new(tty)
            .read_line(&mut response)
            .is_ok()
        && matches!(response.trim(), "yes" | "y")
    {
        return Ok(());
    }
    Err(fail(
        "Trust was not confirmed. Compare the fingerprints before retrying.",
    ))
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
fn print_keys(roster: &Roster, progress: &dyn Progress) -> Result<()> {
    progress.write(&format!(
        "Repository {} (roster {})\n",
        roster.repository, roster.serial
    ));
    for (name, signer) in &roster.signers {
        progress.write(&format!(
            "{name}: {} directories {:?}\n",
            fingerprint(&signer.key)?,
            signer.directories
        ));
    }
    Ok(())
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

fn start(
    ws: &Workspace,
    roster: &Roster,
    author: &Author,
    prompt: &mut dyn Interaction,
    progress: &dyn Progress,
) -> Result<()> {
    clean(ws)?;
    let files = inventory(ws)?;
    let directory = super::ssh::Directory::new()?;
    for (path, doc) in &files {
        progress.write(&format!("{path}: {:?}\n", doc.entries));
        for member in &doc.paths {
            if let Some(bytes) = read(ws.vault_root(), member)? {
                put(&directory.0, member, &bytes)?;
            }
        }
    }
    print_keys(roster, progress)?;
    let parts = super::declarations::preview(ws, progress)?;
    confirm(
        prompt,
        "Sign these files and rules as they are today? Earlier replacements cannot be detected. [y/N] ",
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
        crate::git::commit_two_roots(
            ws.git(),
            ws.vault_root(),
            ws.root(),
            progress,
            message,
            message,
            &paths,
            &metadata,
            &identity,
        )?;
    }
    let mut trust = Trust::default();
    trust.accept(ws, &signed, None, false)?;
    trust.save(ws)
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
    for file in inventory(ws)?.keys() {
        if let Some(bytes) = read(ws.vault_root(), &statement_path(file))? {
            let signer = super::Statement::parse(&bytes)?.signer;
            if roster.signers.get(&signer) != signers.get(&signer) {
                progress.write(&format!(
                    "{file}: signed by {signer}; review and sign again with safix sign {file}.\n"
                ));
            }
        }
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
    local.save(ws)
}

// A revoked key can establish the serial of a predecessor for explicit
// review, never authorize a read or an automatic write.
fn predecessor(
    ws: &Workspace,
    roster: &Roster,
    file: &str,
    directory: &str,
    bytes: &[u8],
) -> Result<Option<super::Statement>> {
    let verify = |keys: &super::Signers| {
        super::Statement::verify(bytes, &roster.repository, keys, file, directory).ok()
    };
    if let Some(record) = verify(&roster.signers) {
        return Ok(Some(record));
    }
    let mut ancestors = roster.parents.clone();
    let mut seen = BTreeSet::new();
    while let Some(hash) = ancestors.pop_first() {
        if !seen.insert(hash.clone()) {
            continue;
        }
        let archived = read(ws.root(), &trust::archive(&hash))?.ok_or_else(super::malformed)?;
        if sha256_hex(&archived) != hash {
            return Err(super::malformed());
        }
        let previous = Roster::parse(&archived)?;
        if let Some(record) = verify(&previous.signers) {
            return Ok(Some(record));
        }
        ancestors.extend(previous.parents);
    }
    Ok(None)
}

fn one(
    ws: &Workspace,
    file: &str,
    roster: &Roster,
    author: &Author,
    prompt: &mut dyn Interaction,
    progress: &dyn Progress,
) -> Result<()> {
    let doc = inventory(ws)?
        .remove(file)
        .ok_or_else(|| fail("Name a declared ciphertext path, relative to the document root."))?;
    let root = ws.vault_root();
    let path = statement_path(file);
    progress.write(&format!("{file}: {:?}\n", doc.entries));
    let mut changes = Vec::new();
    let mut parent = None;
    for commit in trust::history(ws, root, &path, &doc.paths)? {
        let blob = |member: &str| {
            trust::git(
                ws,
                root,
                &["cat-file", "blob", &format!("{commit}:{member}")],
            )
        };
        if let Ok(bytes) = blob(&path)
            && let Some(record) = predecessor(ws, roster, file, &doc.directory, &bytes)?
            && record.files.keys().all(|member| {
                record
                    .verify_bytes(member, blob(member).ok().as_deref())
                    .is_ok()
            })
        {
            parent = Some(bytes);
            break;
        }
        changes.push(commit);
    }
    progress.write(&format!(
        "Commits since the last valid statement: {changes:?}\n"
    ));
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
    confirm(prompt, "Vouch for these files after review? [y/N] ")?;
    let parents: Vec<_> = parent.as_deref().into_iter().collect();
    let bytes = doc
        .signed(&directory.0, file, roster, author, &parents)?
        .ok_or_else(|| {
            fail("No covered files exist. Restore the file or remove its declaration.")
        })?;
    put(root, &path, &bytes)?;
    let identity = ws.git().author_identity(ws.root())?;
    crate::git::commit_written_files(
        ws.git(),
        root,
        progress,
        "chore(safix): sign reviewed secret file",
        &paths,
        Some(&identity),
    )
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
    let _lock = trust::lock(&ws)?;
    let local = Trust::load(&ws)?;
    if matches!(action, Action::Forget | Action::Show) {
        let anchor =
            local.ok_or_else(|| fail("This clone has no trust record. Run safix trust."))?;
        progress.write(&format!(
            "Trusted repository {} roster {} {}\n",
            anchor.repository, anchor.serial, anchor.roster
        ));
        if matches!(action, Action::Forget) {
            confirm_trust("Forget trust in this clone? [y/N] ")?;
            return Trust::forget(&ws);
        }
        return print_keys(
            anchor.trusted.as_ref().ok_or_else(super::malformed)?,
            progress,
        );
    }
    let declared = ws
        .signing_declaration()?
        .ok_or_else(|| fail("Declare signing and at least one signing key first."))?;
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
        return start(&ws, &roster, &author, prompt, progress);
    }
    let bytes = trust::current(&ws)?;
    if matches!(action, Action::Trust) {
        let mut anchor = Trust::default();
        let roster = anchor.accept(&ws, &bytes, None, false)?;
        if let Some(old) = local.as_ref().and_then(|t| t.trusted.as_ref()) {
            progress.write(&format!(
                "Previously trusted repository {}, roster {}. Changes:\n{}",
                old.repository,
                old.serial,
                super::session::roster_delta(old, &roster.signers, &roster.recipients)?
            ));
        }
        print_keys(&roster, progress)?;
        confirm_trust(
            "Compared these fingerprints and repository identifier with a colleague? Trust them? [y/N] ",
        )?;
        if let Some(old) = local.filter(|a| a.repository == roster.repository) {
            anchor.branches = old.branches;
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
    one(&ws, file, &roster, &author, prompt, progress)
}
