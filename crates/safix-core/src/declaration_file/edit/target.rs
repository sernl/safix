//! Select the effective definition before any write, including before a card
//! ceremony. The Nix module reports definitions, not just the merged values.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::Change;
use crate::declaration_file::{DEFAULT_PROFILE, DeclarationFile, merge, names};
use crate::progress::{Progress, note};
use crate::workspace::{DeclarationSource, Workspace};
use crate::{Error, Result};

#[derive(Deserialize)]
struct Definition {
    file: String,
    #[serde(rename = "fromFile")]
    from_file: bool,
    fields: Option<Vec<String>>,
}

type Definitions = BTreeMap<String, Vec<Definition>>;

#[derive(Deserialize)]
struct Sources {
    root: PathBuf,
    path: PathBuf,
    users: Definitions,
    groups: Definitions,
    catalogue: Definitions,
}

fn invalid(file: &str, rule: impl Into<String>) -> Error {
    Error::DeclarationInvalid {
        file: file.to_owned(),
        table: "the declaration to edit".to_owned(),
        rule: rule.into(),
    }
}

fn checked_path(workspace: &Workspace, path: &Path) -> Result<PathBuf> {
    let relative = path
        .strip_prefix(workspace.root())
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| {
            invalid(
                &path.display().to_string(),
                "outside the repository; edit it by hand",
            )
        })?;
    workspace.absolute(relative)
}

fn require_tracked(workspace: &Workspace, path: &Path) -> Result<()> {
    if !workspace
        .git()
        .history_of(workspace.root(), path)
        .is_some_and(|state| state.tracked)
    {
        return Err(invalid(
            &path.display().to_string(),
            "not tracked by this repository; edit it by hand",
        ));
    }
    Ok(())
}

pub(super) fn declarations(workspace: &Workspace) -> Result<Option<Vec<DeclarationFile>>> {
    Ok(Project::load(workspace)?.map(|p| p.files))
}

struct Project {
    root: PathBuf,
    files: Vec<DeclarationFile>,
    nix: Option<Sources>,
}

impl Project {
    fn load(workspace: &Workspace) -> Result<Option<Self>> {
        let (root, nix) = match workspace.declaration_source() {
            DeclarationSource::DeclarationFile { path } => (checked_path(workspace, path)?, None),
            DeclarationSource::Flake { .. } | DeclarationSource::NixEntry { .. } => {
                let Some(source) = workspace
                    .nix()
                    .declaration_file::<Sources>(workspace.root())?
                else {
                    return Ok(None);
                };
                let refuse = || {
                    invalid(
                        &source.path.display().to_string(),
                        "not in this repository's source; edit it by hand",
                    )
                };
                let expected = if workspace.nix().entry().is_some() {
                    workspace.root().to_path_buf()
                } else {
                    workspace
                        .nix()
                        .flake_metadata(workspace.root())
                        .and_then(|meta| meta.path)
                        .ok_or_else(refuse)?
                };
                if expected != source.root {
                    return Err(refuse());
                }
                let relative = source.path.strip_prefix(&expected).map_err(|_| refuse())?;
                let root = checked_path(workspace, &workspace.root().join(relative))?;
                require_tracked(workspace, relative)?;
                (root, Some(source))
            }
        };
        let files = merge::files(&root, workspace.root())?;
        Ok(Some(Self { root, files, nix }))
    }

    fn target(self, workspace: &Workspace, file: String) -> Result<Target> {
        workspace.absolute(&file)?;
        if self.nix.is_some() {
            require_tracked(workspace, Path::new(&file))?;
        }
        Ok(Target {
            relative: file,
            project: Some(self.root),
        })
    }

    fn creation(
        self,
        workspace: &Workspace,
        nix: String,
        progress: &dyn Progress,
    ) -> Result<Target> {
        let file = self
            .files
            .last()
            .ok_or(Error::NotInsideRepository)?
            .file
            .clone();
        if self
            .nix
            .as_ref()
            .is_some_and(|s| s.users.values().flatten().any(|d| !d.from_file))
        {
            note(
                progress,
                &format!("People are also declared in nix; using {nix}, not {file}."),
            );
            return Ok(Target::native(nix));
        }
        self.target(workspace, file)
    }
}

fn unambiguous(definitions: &Definitions, name: &str, file: &str) -> Result<()> {
    let definitions = definitions.get(name).ok_or_else(|| {
        invalid(
            file,
            format!("{name} has no definition in the flake; edit it by hand"),
        )
    })?;
    if let Some(other) = definitions
        .iter()
        .find(|d| !d.from_file || d.fields.is_none())
    {
        return Err(invalid(
            file,
            format!("{name} is also defined in {}; edit it by hand", other.file),
        ));
    }
    Ok(())
}

pub(crate) struct Target {
    pub(crate) relative: String,
    project: Option<PathBuf>,
}

impl Target {
    fn native(relative: String) -> Self {
        Self {
            relative,
            project: None,
        }
    }

    pub(crate) fn toml(&self) -> bool {
        self.project.is_some()
    }

    pub(crate) fn preview(&self, workspace: &Workspace, edited: &str) -> Result<Workspace> {
        let mut view = fresh(workspace);
        if let Some(root) = &self.project {
            let mut files = merge::files(root, workspace.root())?;
            let file = files
                .iter_mut()
                .find(|f| f.file == self.relative)
                .ok_or_else(|| invalid(&self.relative, "no longer part of this project"))?;
            *file = crate::declaration_file::parse::parse_named(edited, &self.relative)?;
            if workspace.resolved_without_nix() {
                view.use_projection(crate::declaration_file::resolve(&merge::merge(files)?)?);
            }
        }
        Ok(view)
    }

    pub(crate) fn create(
        workspace: &Workspace,
        user: &str,
        progress: &dyn Progress,
    ) -> Result<Self> {
        let native = crate::adduser::scaffold_path(user);
        let Some(project) = Project::load(workspace)? else {
            return Ok(Self::native(native));
        };
        project.creation(workspace, native, progress)
    }

    fn user_module(workspace: &Workspace, user: &str) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct Native {
            root: PathBuf,
            users: Definitions,
        }
        let Some(source) = workspace.nix().native_sources::<Native>(workspace.root())? else {
            return Ok(None);
        };
        let Some(entries) = source.users.get(user) else {
            return Ok(None);
        };
        let mut modules = entries.iter().filter_map(|entry| {
            let path = Path::new(&entry.file).strip_prefix(&source.root).ok()?;
            (path.extension()? == "nix").then_some(path)
        });
        let Some(first) = modules.next() else {
            return Ok(None);
        };
        if modules.any(|other| other != first) {
            return Ok(None);
        }
        require_tracked(workspace, first)?;
        let relative = first.display().to_string();
        workspace.absolute(&relative)?;
        Ok(Some(relative))
    }

    pub(crate) fn addition(workspace: &Workspace, user: &str) -> Result<Self> {
        if let Some(project) = Project::load(workspace)? {
            let file = checked_path(workspace, &project.root)?;
            let relative = file
                .strip_prefix(workspace.root())
                .map_err(|_| invalid("safix.toml", "not in this repository"))?;
            return project.target(workspace, relative.display().to_string());
        }
        if let Some(module) = Self::user_module(workspace, user)? {
            return Ok(Self::native(module));
        }
        let module = crate::adduser::scaffold_path(user);
        if workspace.absolute(&module)?.is_file() {
            return Ok(Self::native(module));
        }
        let path = match workspace.declaration_source() {
            DeclarationSource::NixEntry { path } => checked_path(workspace, path)?,
            _ => workspace.root().join("flake.nix"),
        };
        let relative = path
            .strip_prefix(workspace.root())
            .map_err(|_| invalid("flake.nix", "not in this repository"))?;
        Ok(Self::native(relative.display().to_string()))
    }

    pub(crate) fn user(workspace: &Workspace, user: &str) -> Result<Self> {
        let native = crate::adduser::scaffold_path(user);
        let Some(project) = Project::load(workspace)? else {
            return Ok(Self::native(native));
        };
        let Some(owner) = project
            .files
            .iter()
            .rev()
            .find(|f| f.users.contains_key(user))
        else {
            return Ok(Self::native(native));
        };
        if let Some(s) = &project.nix {
            unambiguous(&s.users, user, &owner.file)?;
        }
        let file = owner.file.clone();
        project.target(workspace, file)
    }

    pub(crate) fn group(workspace: &Workspace, group: &str) -> Result<Self> {
        let native = crate::group::declaration_path(group);
        let Some(project) = Project::load(workspace)? else {
            return Ok(Self::native(native));
        };
        let Some(owner) = project
            .files
            .iter()
            .rev()
            .find(|f| f.fleet.groups.contains_key(group))
        else {
            return Ok(Self::native(native));
        };
        if let Some(s) = &project.nix {
            unambiguous(&s.groups, group, &owner.file)?;
        }
        let file = owner.file.clone();
        project.target(workspace, file)
    }

    pub(crate) fn entry(
        workspace: &Workspace,
        user: &str,
        placement: &str,
    ) -> Result<(Self, Option<(String, String)>)> {
        let native = crate::rotate::declaration_path(user);
        let Some(project) = Project::load(workspace)? else {
            return Ok((Self::native(native), None));
        };
        let (entry, profile) = placement
            .split_once(names::PROFILE_SEPARATOR)
            .unwrap_or((placement, DEFAULT_PROFILE));
        let found = project.files.iter().rev().find_map(|file| {
            let declaration = file.profiles.get(profile)?.declarations.get(entry)?;
            Some((file.file.clone(), declaration.key.clone()))
        });
        let Some((file, key)) = found else {
            if project.nix.as_ref().is_some_and(|s| {
                s.users
                    .get(user)
                    .is_some_and(|defs| defs.iter().all(|d| !d.from_file))
            }) {
                return Ok((Self::native(native), None));
            }
            return Err(invalid(
                &project.root.display().to_string(),
                format!(
                    "{placement} is inherited; edit the profile that declares it or add an explicit override"
                ),
            ));
        };
        if let Some(s) = &project.nix {
            if s.catalogue.contains_key(placement) {
                unambiguous(&s.catalogue, placement, &file)?;
            }
            unambiguous(&s.users, user, &file)?;
        }
        Ok((
            project.target(workspace, file)?,
            Some((profile.to_owned(), key)),
        ))
    }

    pub(crate) fn write(
        &self,
        workspace: &Workspace,
        original: &str,
        edited: &str,
        change: Change<'_>,
    ) -> Result<()> {
        let path = workspace.absolute(&self.relative)?;
        let Some(root) = &self.project else {
            atomic_write(&path, edited)?;
            let checked = if workspace.nix().parses(&path) {
                change.check_groups(workspace, &self.relative)
            } else {
                Err(Error::Unparsable {
                    path: path.display().to_string(),
                })
            };
            if checked.is_err() {
                atomic_write(&path, original)?;
            }
            return checked;
        };
        let mut files = merge::files(root, workspace.root())?;
        let file = files
            .iter_mut()
            .find(|file| file.file == self.relative)
            .ok_or_else(|| invalid(&self.relative, "no longer part of this project"))?;
        change.check(file, edited)?;
        if workspace.resolved_without_nix() {
            crate::declaration_file::resolve(&merge::merge(files)?)?;
        }
        if workspace.read_relative(&self.relative)?.as_deref() != Some(original) {
            return Err(invalid(
                &self.relative,
                "changed while preparing the edit; try again",
            ));
        }
        atomic_write(&path, edited)?;
        if !workspace.resolved_without_nix() {
            let checked = change
                .check_groups(workspace, &self.relative)
                .and_then(|()| fresh(workspace).policy_text().map(|_| ()));
            if let Err(error) = checked {
                atomic_write(&path, original)?;
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn restore(
        &self,
        workspace: &Workspace,
        edited: &str,
        original: &str,
    ) -> Result<()> {
        if workspace.read_relative(&self.relative)?.as_deref() != Some(edited) {
            return Err(invalid(
                &self.relative,
                "changed while signing; restore the original by hand",
            ));
        }
        atomic_write(&workspace.absolute(&self.relative)?, original)
    }
}

pub(crate) fn atomic_write(path: &Path, text: &str) -> Result<()> {
    let proposed = path.with_added_extension("proposed");
    let error = |cause| Error::FileUnwritable {
        path: proposed.display().to_string(),
        cause,
    };
    let mut output = std::fs::File::create_new(&proposed).map_err(error)?;
    let written = output
        .write_all(text.as_bytes())
        .and_then(|()| output.set_permissions(path.metadata()?.permissions()))
        .and_then(|()| std::fs::rename(&proposed, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&proposed);
    }
    written.map_err(error)
}

pub(crate) fn fresh(workspace: &Workspace) -> Workspace {
    Workspace::at(
        workspace.root().to_path_buf(),
        workspace.vault_root().to_path_buf(),
        workspace.git().clone(),
        workspace.nix().clone(),
        workspace.sops().clone(),
    )
    .with_source(workspace.declaration_source().clone())
    .with_profile(
        workspace
            .profile_selected()
            .then(|| workspace.profile().to_owned()),
    )
}
