//! Writing one value into the file the declarations place it in.
//!
//! The order below is the safety property, and it is why this sequence lives in
//! the library rather than in the command. Each step is a refusal that has to
//! happen before the step after it:
//!
//! 1. resolve the name, refusing one no declaration places and a public output,
//!    which only its generator writes;
//! 2. refuse the repository states in which a commit would mean something other
//!    than what its message says — before the operator is asked for anything,
//!    so a refusal costs them nothing they have typed;
//! 3. prepare a candidate document beside the target, never in place;
//! 4. read the value;
//! 5. write it into the candidate through `sops`;
//! 6. refuse the candidate whose recipients are not the declared audience;
//! 7. rename the candidate over the target;
//! 8. stamp the value as changed, when it changed;
//! 9. stage and commit those paths alone.
//!
//! Six comes after five and before seven for the reason
//! [`Error::RecipientDrift`] gives: `sops set` takes an existing file's
//! recipients from that file's own metadata, so the only document that can be
//! judged is the one that was actually produced, and the only moment it can be
//! judged in is before it lands. A refusal there is a run that never wrote —
//! [`scratch`] removes the candidate and any directory the run created.
//!
//! Nothing here has a terminal in it. The value arrives through [`ValueSource`],
//! which is the command's to implement, and the running commentary goes to a
//! [`Progress`] rather than to standard error.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::progress::{Progress, log, note};
use crate::secret::Secret;
use crate::sops::document;
use crate::workspace::Workspace;
use crate::{scratch, stamps};

/// Where the value comes from.
///
/// One method rather than two, because reading a value twice and comparing the
/// entries is one act with one outcome: the caller that prompts is also the
/// caller that knows whether a terminal was involved, and splitting it would put
/// half of that knowledge here.
///
/// Four implementations, and only two of them are in this crate. The command owns
/// the prompt that reads a typed value twice and the stream that reads a piped one
/// once, because both are about a terminal; [`crate::edit`] owns the buffer and
/// [`crate::bridge`] the value clan already handed over. Everything after the read
/// is this module's, identically for all four.
pub trait ValueSource {
    /// The value for this user's secret of this name.
    ///
    /// # Errors
    ///
    /// Whatever reading it failed with; [`Error::EmptyValue`] and
    /// [`Error::EntriesDiffer`] are the two refusals an interactive
    /// implementation raises.
    fn read(&mut self, user: &str, name: &str) -> Result<Secret>;
}

/// Set one value, and commit the file holding it.
///
/// Returns zero, or the status `sops` exited with when `sops` refused — which
/// the command exits with in turn, having printed nothing of its own, because
/// sops's standard error is inherited and it has already said why.
///
/// # Errors
///
/// Every refusal on the path above: [`Error::UnknownUser`],
/// [`Error::UnknownName`], [`Error::PublicNotEditable`],
/// [`Error::NotAYamlPath`], [`Error::MidOperation`],
/// [`Error::ConflictEntries`], [`Error::UncommittedChanges`],
/// [`Error::NoCreationRule`], [`Error::NoAudienceForFile`] and
/// [`Error::RecipientDrift`] among them.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    source: &mut dyn ValueSource,
    user: &str,
    name: &str,
) -> Result<i32> {
    run_committing(
        workspace,
        progress,
        source,
        user,
        name,
        &format!("chore(safix): set {name} for {user}"),
    )
}

/// The same write, committed under a subject the caller chose.
///
/// The bridge is the caller that needs this: a value arriving through a mapping
/// is not "set by hand", and a commit saying it was would be the one sentence in
/// the history that is wrong about where the value came from. Everything else —
/// the ordering above, every refusal in it, the staged write and the rename — is
/// the same code, which is the point: an imported value takes the hand-set
/// path's refusals because it *is* the hand-set path.
///
/// # Errors
///
/// Every refusal [`run`] raises.
pub fn run_committing(
    workspace: &Workspace,
    progress: &dyn Progress,
    source: &mut dyn ValueSource,
    user: &str,
    name: &str,
    subject: &str,
) -> Result<i32> {
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;

    let placement = workspace.resolve_in_profile(user, name)?;
    workspace.refuse_public_output(user, name, placement)?;
    let relative = placement.file.clone();
    let key = placement.key.clone();

    workspace.refuse_unwalkable_storage()?;
    refuse_bad_repository_state(workspace, &[(workspace.vault_root(), relative.as_str())])?;
    workspace.prepare_write(placement)?;

    let absolute = workspace.vault_absolute(&relative)?;
    let candidate = candidate_path(&absolute);
    scratch::register_file(&candidate);

    log(
        progress,
        &format!(
            "safix: {name} ({origin}, owner {owner}) -> {relative} [{key}]",
            origin = placement.origin,
            owner = placement.owner,
        ),
    );

    if absolute.exists() {
        std::fs::copy(&absolute, &candidate).map_err(|cause| Error::FileUnwritable {
            path: candidate.display().to_string(),
            cause,
        })?;
    } else {
        if let Some(directory) = absolute.parent()
            && !directory.is_dir()
        {
            scratch::register_dir(directory);
            std::fs::create_dir_all(directory).map_err(|cause| Error::FileUnwritable {
                path: directory.display().to_string(),
                cause,
            })?;
        }
        note(
            progress,
            &format!(
                "{relative} does not exist yet; creating it through sops so the creation rules apply."
            ),
        );
        if matches!(placement.format, crate::ciphertext::Format::Yaml) && !key.is_empty() {
            let config = workspace.stage_vault_rules()?;
            let _quiet = scratch::quiet();
            workspace.sops().create_empty_document(
                workspace.document_root(),
                &relative,
                &key,
                &candidate,
                config.as_deref(),
            )?;
        }
        if let Some(status) = scratch::interrupted() {
            return Ok(status);
        }
    }

    let value = source.read(user, name)?;
    if let Some(status) = scratch::interrupted() {
        return Ok(status);
    }

    {
        let _quiet = scratch::quiet();
        let data_key = DataKey::of(&absolute);
        write_candidate(workspace, &relative, &candidate, &key, &value, data_key)?;
    }
    // Where bash's `trap ... INT` would have run: after the foreground child was
    // waited on and before the next command, which here is the rename. A run
    // that reached this having been interrupted stops with nothing renamed and
    // nothing committed, and the guard sweeps the candidate on the way out.
    if let Some(status) = scratch::interrupted() {
        return Ok(status);
    }

    if !matches!(placement.format, crate::ciphertext::Format::Age) {
        refuse_recipient_drift(workspace, &relative, &candidate)?;
    }

    let exposures = crate::exposure::Record::load(workspace)?;
    let replacement = exposures.replacement(workspace, placement, &value, progress)?;
    std::fs::rename(&candidate, &absolute).map_err(|cause| Error::FileUnwritable {
        path: absolute.display().to_string(),
        cause,
    })?;
    scratch::keep_dirs();

    let changed = if workspace.staged {
        true
    } else if let Some(session) = &workspace.signed {
        session.changed(&relative)?
    } else {
        value_changed(workspace, std::slice::from_ref(&relative))?
    };
    let mut written = vec![relative.clone()];
    if changed {
        // After the value is in place and before the commit that names both, so
        // the stamp and the value it dates land in one commit or in none.
        stamps::record(workspace, placement, stamps::now(), replacement)?;
        written.push(placement.stamp_record.clone());
    }

    workspace.commit_documents(progress, workspace.vault_message(subject), &written)?;
    crate::pending::disclose(workspace, progress, std::slice::from_ref(&relative))?;
    if !workspace.staged && workspace.vault_root() != workspace.root() {
        workspace.record_vault_commit(progress)?;
    }
    report_expiry(progress, user, name, placement.expires.as_deref());
    Ok(0)
}

fn report_expiry(progress: &dyn Progress, user: &str, name: &str, expires: Option<&str>) {
    if let Some(date) = expires
        && stamps::expiration(date).is_some_and(|expiry| expiry <= stamps::now())
    {
        note(
            progress,
            &format!(
                "{user}/{name} is still expired until you update expires (currently {date} UTC)."
            ),
        );
    }
}

// A repeated value must not move its stamp. Compare the staged document
// before touching the stamp that would travel in the same commit.
fn value_changed(workspace: &Workspace, paths: &[String]) -> Result<bool> {
    let git = workspace.git();
    let root = workspace.vault_root();
    git.stage(root, paths)
        .and_then(|()| git.has_staged_changes(root, paths))
        .map_err(|error| workspace.vault_commit_error(error))
}

/// Hands `set` a value read before the write began.
pub(crate) struct Given(pub(crate) Option<Secret>);

impl ValueSource for Given {
    fn read(&mut self, _user: &str, _name: &str) -> Result<Secret> {
        self.0.take().ok_or(Error::EmptyValue)
    }
}

/// Whether a file holds a value under a key, answered from the document's
/// structure as `check` answers it, without decrypting. An empty key is a
/// whole-file value.
pub(crate) fn holds_value(workspace: &Workspace, file: &str, key: &str) -> Result<bool> {
    if key.is_empty() {
        return Ok(crate::public::holds_a_value(
            &workspace.vault_absolute(file)?,
        ));
    }
    Ok(match workspace.read_vault_relative(file)? {
        Some(text) => document::keys_of(&text)?
            .get(key)
            .is_some_and(|state| !state.empty),
        None => false,
    })
}

/// Where `set --missing` asks for each value.
pub trait Prompt {
    /// The value for this entry, or `None` to leave it without one.
    ///
    /// # Errors
    ///
    /// Whatever reading it failed with; [`Error::EntriesDiffer`] for two
    /// entries that disagree.
    fn value(&mut self, user: &str, name: &str) -> Result<Option<Secret>>;
}

/// The entries `set --missing` asks for: required in the selected profile,
/// stored rather than derived, minted by no generator, and holding no value.
/// In entry-name order, as the contract lists them.
///
/// # Errors
///
/// Whatever reading the declarations or a governed document refuses.
pub fn missing_entries(workspace: &Workspace, user: &str) -> Result<Vec<(String, String)>> {
    let mut missing = Vec::new();
    for (entry, delivered) in crate::deliver::deliverable(workspace, user)? {
        let Some(placement) = delivered.placement.as_deref() else {
            continue;
        };
        if !delivered.required || delivered.generated {
            continue;
        }
        let resolved = workspace.resolve(user, placement)?;
        if resolved.public.is_some() || holds_value(workspace, &resolved.file, &resolved.key)? {
            continue;
        }
        missing.push((entry, placement.to_owned()));
    }
    Ok(missing)
}

/// Ask for every entry [`missing_entries`] names, one at a time, committing
/// each value as [`run`] does. An entry the prompt leaves empty is skipped and
/// named at the end.
///
/// Every file the run may write is judged before the first prompt, so a
/// refusal costs nothing typed.
///
/// # Errors
///
/// Every refusal of [`run`].
pub fn run_missing(
    workspace: &Workspace,
    progress: &dyn Progress,
    prompt: &mut dyn Prompt,
    user: &str,
) -> Result<i32> {
    run_missing_among(workspace, progress, prompt, user, None)
}

/// [`run_missing`] for the entries `among` names alone, or for every missing
/// entry when it is `None`; an entry `among` names that holds a value or has
/// a generator is not asked for. They are asked for in the order given.
///
/// # Errors
///
/// Every refusal of [`run`].
pub fn run_missing_among(
    workspace: &Workspace,
    progress: &dyn Progress,
    prompt: &mut dyn Prompt,
    user: &str,
    among: Option<&[String]>,
) -> Result<i32> {
    workspace.refuse_unwalkable_storage()?;
    let mut wanted = missing_entries(workspace, user)?;
    if let Some(among) = among {
        wanted.retain(|(entry, _)| among.contains(entry));
        wanted.sort_by_key(|(entry, _)| among.iter().position(|name| name == entry));
    }
    let mut files = Vec::new();
    for (_, placement) in &wanted {
        files.push(workspace.resolve(user, placement)?.file.clone());
    }
    let touches: Vec<(&Path, &str)> = files
        .iter()
        .map(|file| (workspace.vault_root(), file.as_str()))
        .collect();
    refuse_bad_repository_state(workspace, &touches)?;
    let writes = wanted
        .iter()
        .map(|(_, placement)| workspace.resolve(user, placement))
        .collect::<Result<Vec<_>>>()?;
    workspace.prepare_writes(&writes)?;
    if wanted.is_empty() {
        progress.write(&format!(
            "safix: every required entry {user} holds has a value or a generator\n"
        ));
        return Ok(0);
    }

    let mut skipped = Vec::new();
    for (entry, placement) in &wanted {
        let resolved = workspace.resolve(user, placement)?;
        progress.write(&format!(
            "safix: {entry} -> {} [{}]; an empty answer skips it\n",
            resolved.file, resolved.key
        ));
        let Some(value) = prompt.value(user, entry)? else {
            skipped.push(entry.clone());
            continue;
        };
        let status = run_committing(
            workspace,
            progress,
            &mut Given(Some(value)),
            user,
            placement,
            &format!("chore(safix): set {entry} for {user}"),
        )?;
        if status != 0 {
            return Ok(status);
        }
    }
    if !skipped.is_empty() {
        progress.write(&format!(
            "safix: skipped, still without a value: {}\n",
            skipped.join(", ")
        ));
    }
    Ok(0)
}

/// Keep the candidate beside its target for an atomic final rename, retaining
/// the extension for upstream tools that infer a format from the filename.
pub(crate) fn candidate_path(absolute: &Path) -> PathBuf {
    let mut name = absolute.as_os_str().to_owned();
    name.push(format!(".safix-tmp.{}", std::process::id()));
    if let Some(extension) = absolute.extension() {
        name.push(".");
        name.push(extension);
    }
    PathBuf::from(name)
}

/// Where the data key a sops candidate is under came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataKey {
    /// Drawn by this run: the candidate was created here or encrypted afresh.
    Drawn,
    /// Copied with the committed file, so possibly as old as the file and held
    /// by everyone the file has ever named.
    Inherited,
}

impl DataKey {
    /// The data key a candidate copied from `committed` starts under: the
    /// committed file's when there is one, and one this run draws when not.
    pub(crate) fn of(committed: &Path) -> Self {
        if committed.exists() {
            Self::Inherited
        } else {
            Self::Drawn
        }
    }
}

/// Write a staged document using its declared format and audience, and answer
/// where the data key it is left under came from.
///
/// A new value is never left under an [`DataKey::Inherited`] data key: whoever
/// the file named in any earlier commit can unwrap that key with their own
/// identity, so a value written in place under it is drawn a new data key
/// before it is verified. A write that changes nothing replaces nothing.
/// Native age has no inspectable recipient roster: its recipient guarantee is
/// the explicit encryption call, followed by a plaintext equality check; every
/// native age encryption draws its own file key.
pub(crate) fn write_candidate(
    workspace: &Workspace,
    relative: &str,
    candidate: &Path,
    key: &str,
    value: &Secret,
    data_key: DataKey,
) -> Result<DataKey> {
    write_candidate_as(
        workspace,
        relative,
        candidate,
        key,
        value,
        data_key,
        &crate::ciphertext::Identities::from_environment()?,
    )
}

/// [`write_candidate`], reading and verifying the candidate under the
/// identities given rather than the operator's own.
pub(crate) fn write_candidate_as(
    workspace: &Workspace,
    relative: &str,
    candidate: &Path,
    key: &str,
    value: &Secret,
    data_key: DataKey,
    identities: &crate::ciphertext::Identities,
) -> Result<DataKey> {
    let audience =
        workspace
            .audiences()?
            .for_file(relative)
            .ok_or_else(|| Error::NoAudienceForFile {
                file: relative.to_owned(),
            })?;
    let format = audience.format;
    if format != crate::ciphertext::Format::Age && candidate.exists() {
        refuse_recipient_drift(workspace, relative, candidate)?;
    }
    let destination = crate::ciphertext::Source {
        path: candidate.to_path_buf(),
        format,
        key: key.to_owned(),
    };
    let data_key = if candidate.exists() && !key.is_empty() {
        let before = read_candidate(candidate)?;
        if !crate::ciphertext::set_value(&destination, value, identities)? {
            crate::ciphertext::write(&destination, value, &audience.recipients, identities)?;
            DataKey::Drawn
        } else if data_key == DataKey::Inherited && read_candidate(candidate)? != before {
            crate::ciphertext::replace_data_key(&destination, identities)?;
            DataKey::Drawn
        } else {
            data_key
        }
    } else if !candidate.exists()
        || !crate::ciphertext::read(&destination, identities)?.equals(value)
    {
        crate::ciphertext::write(&destination, value, &audience.recipients, identities)?;
        DataKey::Drawn
    } else {
        data_key
    };
    let verified = crate::ciphertext::read(&destination, identities)?;
    if !verified.equals(value) {
        return Err(Error::DocumentOperation {
            operation: "verify ciphertext candidate",
            path: candidate.display().to_string(),
            cause: "candidate does not preserve the supplied value".into(),
        });
    }
    Ok(data_key)
}

/// A candidate's public bytes, compared before and after an in-place write.
fn read_candidate(candidate: &Path) -> Result<Vec<u8>> {
    std::fs::read(candidate).map_err(|cause| Error::FileUnreadable {
        path: candidate.display().to_string(),
        cause,
    })
}

/// The states in which a commit would mean something other than what its
/// message says.
///
/// Judged before the operator is asked for anything: a refusal that arrives
/// after they have typed a secret twice is a refusal that costs them the
/// typing. Takes the whole set of `(root, relative)` pairs one operation is
/// about to touch, checked in order and refusing on the first failure before
/// any of them is written — the vault-root preflight, generalized from a single
/// vault-root check to cover a cross-root operation's declaration-root paths
/// too, in the same call. Every pair is walked first, before git runs, so a
/// path through a link or into `.git` is refused before anything else.
///
/// # Errors
///
/// [`Error::StoragePathUnwalkable`], [`Error::MidOperation`],
/// [`Error::ConflictEntries`] or [`Error::UncommittedChanges`].
pub fn refuse_bad_repository_state(workspace: &Workspace, touches: &[(&Path, &str)]) -> Result<()> {
    for &(root, relative) in touches {
        crate::workspace::beneath(root, relative, root != workspace.root())?;
    }
    let git = workspace.git();
    for &(root, relative) in touches {
        if let Some(operation) = git.operation_in_progress(root)? {
            return Err(Error::MidOperation {
                state: operation.state,
                marker: operation.marker.display().to_string(),
            });
        }
        if git.has_conflict_entries(root, relative)? {
            return Err(Error::ConflictEntries {
                file: relative.to_owned(),
            });
        }
        let status = git.status_of(root, relative)?;
        let status = status.trim_end_matches('\n');
        if !status.is_empty() {
            return Err(Error::UncommittedChanges {
                file: relative.to_owned(),
                status: status.to_owned(),
            });
        }
    }
    Ok(())
}

/// Refuse a candidate document whose recipients are not the audience the
/// declarations name for the path it is about to occupy.
///
/// Judged on the candidate rather than on the file in place, which is also what
/// covers the new-file case: the recipients there came from a `.sops.yaml`
/// creation rule that may itself be stale.
///
/// Both sides are the ones `check` uses — the declared side is
/// `flake.safix.lib.audiences` and the actual side is
/// [`document::recipients_of`] — so the two cannot disagree about a file this
/// wrote and that then reports as drifted.
///
/// # Errors
///
/// [`Error::NoAudienceForFile`], [`Error::CandidateRecipientsUnreadable`] or
/// [`Error::RecipientDrift`].
pub fn refuse_recipient_drift(
    workspace: &Workspace,
    relative: &str,
    candidate: &Path,
) -> Result<()> {
    let declared = workspace
        .audiences()?
        .for_file(relative)
        .ok_or_else(|| Error::NoAudienceForFile {
            file: relative.to_owned(),
        })?
        .recipients
        .clone();

    let text = std::fs::read_to_string(candidate).map_err(|cause| Error::FileUnreadable {
        path: candidate.display().to_string(),
        cause,
    })?;
    let actual =
        document::recipients_of(&text).map_err(|cause| Error::CandidateRecipientsUnreadable {
            file: relative.to_owned(),
            cause: Box::new(cause),
        })?;

    let found = document::drift(&actual, &declared);
    if found.is_empty() {
        return Ok(());
    }
    Err(Error::RecipientDrift {
        file: relative.to_owned(),
        extra: found.extra,
        missing: found.missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_candidate_sits_beside_the_target_and_keeps_the_yaml_suffix() {
        let candidate = candidate_path(Path::new("/srv/fleet/secrets/alice/secrets.yaml"));
        assert_eq!(
            candidate.parent(),
            Path::new("/srv/fleet/secrets/alice/secrets.yaml").parent()
        );
        assert_eq!(
            candidate.extension().and_then(std::ffi::OsStr::to_str),
            Some("yaml")
        );
        assert!(
            candidate
                .to_string_lossy()
                .starts_with("/srv/fleet/secrets/alice/secrets.yaml.safix-tmp.")
        );
    }
}

/// The three preflight cases, at [`refuse_bad_repository_state`]'s own
/// level rather than through a full command: both roots clean, the vault
/// root dirty with the declaration root clean, and the reverse. Each dirty
/// case is an untracked file sitting at the path the touch names — the
/// simplest state [`crate::git::Git::status_of`]'s `--untracked-files=all`
/// already reports as non-empty.
///
/// The drill — narrowing the touch list to the declaration root
/// alone turns the vault-dirty case green when it should refuse — was
/// observed manually rather than encoded as a standing test: calling
/// `refuse_bad_repository_state` with only `[(declaration_root, "user.nix")]`
/// in [`the_vault_root_being_dirty_is_refused_naming_it`]'s own fixture
/// returns `Ok(())`, which is the evidence the vault-root check is
/// independently needed rather than redundant with the declaration
/// root's.
#[cfg(test)]
mod preflight_tests {
    use std::process::Command;

    use super::*;
    use crate::git::Git;
    use crate::nix::Nix;
    use crate::sops::Sops;

    fn init_repo(root: &Path) {
        std::fs::create_dir_all(root).expect("a temporary directory can be made");
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["init", "-q"])
            .status()
            .expect("git can be run");
        assert!(status.success());
    }

    fn workspace_at(root: &Path, vault_root: &Path) -> Workspace {
        Workspace::at(
            root.to_path_buf(),
            vault_root.to_path_buf(),
            Git::default(),
            Nix::from_environment(),
            Sops::from_environment(),
        )
    }

    struct TwoRoots {
        scratch: PathBuf,
        vault: PathBuf,
        declaration: PathBuf,
    }

    impl TwoRoots {
        fn new(label: &str) -> Self {
            let scratch = std::env::temp_dir()
                .join(format!("safix-preflight-{label}-{}", std::process::id()));
            let vault = scratch.join("vault");
            let declaration = scratch.join("declaration");
            init_repo(&vault);
            init_repo(&declaration);
            Self {
                scratch,
                vault,
                declaration,
            }
        }
    }

    impl Drop for TwoRoots {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.scratch);
        }
    }

    #[test]
    fn both_roots_clean_admits_the_touches() {
        let fixture = TwoRoots::new("clean");
        let workspace = workspace_at(&fixture.declaration, &fixture.vault);
        refuse_bad_repository_state(
            &workspace,
            &[
                (&fixture.vault, "secrets/opaque.yaml"),
                (&fixture.declaration, "user.nix"),
            ],
        )
        .expect("two clean roots admit the touches");
    }

    #[test]
    fn the_vault_root_being_dirty_is_refused_naming_it() {
        let fixture = TwoRoots::new("vault-dirty");
        std::fs::write(fixture.vault.join("secrets-opaque.yaml"), "stray\n")
            .expect("an untracked file can be written");
        let workspace = workspace_at(&fixture.declaration, &fixture.vault);
        let error = refuse_bad_repository_state(
            &workspace,
            &[
                (&fixture.vault, "secrets-opaque.yaml"),
                (&fixture.declaration, "user.nix"),
            ],
        )
        .expect_err("an untracked file at the touched path refuses");
        assert!(
            matches!(&error, Error::UncommittedChanges { file, .. } if file == "secrets-opaque.yaml"),
            "the refusal names the vault-root path: {error:?}"
        );
    }

    #[test]
    fn the_declaration_root_being_dirty_is_refused_naming_it() {
        let fixture = TwoRoots::new("declaration-dirty");
        std::fs::write(fixture.declaration.join("user.nix"), "{ }\n")
            .expect("an untracked file can be written");
        let workspace = workspace_at(&fixture.declaration, &fixture.vault);
        let error = refuse_bad_repository_state(
            &workspace,
            &[
                (&fixture.vault, "secrets-opaque.yaml"),
                (&fixture.declaration, "user.nix"),
            ],
        )
        .expect_err("an untracked file at the touched path refuses");
        assert!(
            matches!(&error, Error::UncommittedChanges { file, .. } if file == "user.nix"),
            "the refusal names the declaration-root path: {error:?}"
        );
    }
}
