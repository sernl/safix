//! Scaffolding `safix.toml` for a project that declares nothing yet.
//!
//! The file names the project, one person with their recipient and, from a
//! dotenv file, one declaration per key in source order: names only. The
//! source's values are read as far as the reader must to find where each
//! assignment ends, and dropped unused. The person's recipient is the identity
//! this machine already holds, or one minted now; an identity is appended,
//! never replaced. `.sops.yaml` is written from the new declarations and the
//! two files are committed together, so the first `safix import` needs no
//! `safix fix`.
//!
//! No nix file is written: beside a `flake.nix`, the line that points the nix
//! surface at the new file is printed for its owner to add.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::adduser::Confirm;
use crate::declaration_file::{self, FILE_NAME};
use crate::error::{Error, Result};
use crate::git::{self, Git};
use crate::import::{self, Format};
use crate::nix::Nix;
use crate::progress::Progress;
use crate::sops::Sops;
use crate::workspace::{DeclarationSource, Workspace, login_name};

/// The alphabet a declared person's name is drawn from.
const NAME_PATTERN: &str = "[a-z0-9][a-z0-9_-]*";

/// What an invocation asked for.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// A dotenv file whose keys become declarations.
    pub from: Option<PathBuf>,
    /// The person, when not the login name.
    pub user: Option<String>,
    /// Their recipient, when not this machine's identity.
    pub recipient: Option<String>,
    /// The project's name, when not the repository directory's.
    pub project: Option<String>,
    /// Mint a classic X25519 identity rather than a hybrid post-quantum one
    /// when one is minted.
    pub classic: bool,
    /// Skip the confirmation.
    pub assume_yes: bool,
}

/// One declaration `init` writes.
struct Declared {
    key: String,
    line: Option<usize>,
}

/// Write `safix.toml` and `.sops.yaml` at the repository root and commit them.
///
/// # Errors
///
/// [`Error::NotInsideRepository`], [`Error::InitDeclarationsExist`],
/// [`Error::BadUserName`], [`Error::HardwareRecipient`],
/// [`Error::BadRecipient`], [`Error::ImportKeyUnmappable`], every refusal of
/// the dotenv reader and of the declaration file's own reader,
/// [`Error::ScaffoldDeclined`], and the repository-state refusals of a commit.
pub fn run(progress: &dyn Progress, confirm: &mut dyn Confirm, request: &Request) -> Result<()> {
    let git = Git::from_environment();
    let root = git.repository_root()?;
    for existing in [FILE_NAME, ".sops.yaml"] {
        if root.join(existing).exists() {
            return Err(Error::InitDeclarationsExist {
                file: existing.to_owned(),
            });
        }
    }

    let declared = match &request.from {
        Some(path) => names(path)?,
        None => Vec::new(),
    };
    let user = request.user.clone().unwrap_or_else(login_name);
    refuse_bad_name(&user)?;
    let project = request.project.clone().unwrap_or_else(|| {
        root.file_name().map_or_else(
            || "project".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    });

    let path = root.join(FILE_NAME);
    let workspace = Workspace::at(
        root.clone(),
        root.clone(),
        git.clone(),
        Nix::from_environment(),
        Sops::from_environment(),
    )
    .with_source(DeclarationSource::DeclarationFile { path: path.clone() });
    crate::set::refuse_bad_repository_state(
        &workspace,
        &[(root.as_path(), FILE_NAME), (root.as_path(), ".sops.yaml")],
    )?;

    let existing = match &request.recipient {
        Some(recipient) => {
            crate::adduser::refuse_bad_recipient(
                recipient,
                &crate::recipient::Plugins::built_in(),
            )?;
            Some(recipient.clone())
        }
        None => crate::keygen::existing_recipient(),
    };

    if let Some(source) = &request.from {
        let entries: Vec<String> = declared.iter().map(|key| entry_name(&key.key)).collect();
        if let Some(disclosure) = import::disclosure(&root, &git, source, &user, &entries) {
            progress.write(&disclosure);
        }
    }
    progress.write(&plan(
        &user,
        existing.as_deref(),
        &declared,
        !request.classic,
    ));
    if !request.assume_yes && !confirm.scaffold("  write these? [y/N] ")? {
        return Err(Error::ScaffoldDeclined);
    }

    let recipient = if let Some(recipient) = existing {
        recipient
    } else {
        let minted = crate::identity::generate_age(!request.classic)?;
        progress.write(&format!(
            "safix: minted an identity for {user} and appended it to {}; the private half \
            stays there and is not printed\n",
            crate::keygen::identity_file().display()
        ));
        minted
    };

    declaration_file::edit::write_checked(
        &path,
        &text(&project, &user, &recipient, &declared),
        &root,
    )?;
    let staging = workspace.absolute(".sops.yaml.new")?;
    workspace.write_policy_to(&staging)?;
    let policy = workspace.absolute(".sops.yaml")?;
    std::fs::rename(&staging, &policy).map_err(|cause| Error::FileUnwritable {
        path: policy.display().to_string(),
        cause,
    })?;

    let identity = git.author_identity(&root)?;
    git::commit_written_files(
        &git,
        &root,
        progress,
        "feat(safix): initialise declarations",
        &[FILE_NAME.to_owned(), ".sops.yaml".to_owned()],
        Some(&identity),
    )?;

    progress.write(&next(&root, request.from.as_deref()));
    Ok(())
}

/// The keys of a dotenv file, each refused when `run` could not deliver it.
fn names(path: &Path) -> Result<Vec<Declared>> {
    let source = import::open(&path.display().to_string(), Some(Format::Dotenv))?;
    let mut declared = Vec::new();
    for assignment in source.assignments {
        if let Some(reason) = crate::deliver::variable::refusal(&assignment.key) {
            return Err(Error::ImportKeyUnmappable {
                key: assignment.key,
                line: assignment.line,
                reason,
            });
        }
        let entry = entry_name(&assignment.key);
        if !is_name(&entry) || entry.contains("--") || entry.ends_with('-') {
            return Err(Error::ImportKeyUnmappable {
                key: assignment.key,
                line: assignment.line,
                reason: "its lowercase form is not an entry name, which matches [a-z0-9][a-z0-9_-]*",
            });
        }
        declared.push(Declared {
            key: assignment.key,
            line: assignment.line,
        });
    }
    Ok(declared)
}

/// The entry name a key is declared under: its lowercase form.
fn entry_name(key: &str) -> String {
    key.to_ascii_lowercase()
}

fn is_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn refuse_bad_name(user: &str) -> Result<()> {
    if is_name(user) {
        return Ok(());
    }
    Err(Error::BadUserName {
        name: user.to_owned(),
        pattern: NAME_PATTERN.to_owned(),
    })
}

/// The file's text. Strings are written through the TOML writer so a project
/// name holding a quote stays one string.
fn text(project: &str, user: &str, recipient: &str, declared: &[Declared]) -> String {
    let string = |value: &str| toml_edit::Value::from(value).to_string();
    let mut text = format!(
        "[project]\nname = {}\nrevision = \"1.0\"\n\n[users.{user}]\nrecipient = {}\n\n\
        [profiles.default]\n",
        string(project),
        string(recipient),
    );
    for key in declared {
        if import::env_shaped(&key.key) {
            let _ = writeln!(text, "{} = {{}}", key.key);
        } else {
            let _ = writeln!(
                text,
                "{} = {{ variable = {} }}",
                entry_name(&key.key),
                string(&key.key)
            );
        }
    }
    text
}

fn plan(user: &str, recipient: Option<&str>, declared: &[Declared], hybrid: bool) -> String {
    let who = match recipient {
        Some(recipient) => format!("  {user}, recipient {recipient}\n"),
        None => format!(
            "  {user}, with a new {} identity minted on this machine\n",
            if hybrid {
                "hybrid post-quantum"
            } else {
                "classic X25519"
            }
        ),
    };
    let keys: String = declared
        .iter()
        .map(|key| match key.line {
            Some(line) => format!("  {} (line {line})\n", key.key),
            None => format!("  {}\n", key.key),
        })
        .collect();
    format!(
        "safix: init writes {FILE_NAME} and .sops.yaml and commits them, declaring\n{who}\
        and {} entr{} in the default profile, by name only:\n{keys}",
        declared.len(),
        if declared.len() == 1 { "y" } else { "ies" },
    )
}

fn next(root: &Path, source: Option<&Path>) -> String {
    let mut text = if let Some(path) = source {
        format!(
            "\nNext, bring the values into custody and remove the plaintext, then run with them:\n\
            \n\
            \x20   safix import {} --delete-source\n\
            \x20   safix run --all -- <command>\n",
            path.display()
        )
    } else {
        String::from(
            "\nAdd a name such as API_TOKEN = {} under [profiles.default] in safix.toml, \
             then run safix fix and review the changes before committing.\n",
        )
    };
    if root.join("flake.nix").exists() {
        text.push_str(
            "\nThis repository has a flake.nix, which safix does not edit. Until it reads the\n\
            file, safix resolves safix.toml without nix. To make the flake read it, add, in a\n\
            flake-parts flake:\n\
            \n\
            \x20   flake.safix.declarationFile = ./safix.toml;\n\
            \n\
            or, in a plain flake:\n\
            \n\
            \x20   safix.lib = inputs.safix.lib.mkVault {\n\
            \x20     modules = [ { flake.safix.declarationFile = ./safix.toml; } ];\n\
            \x20     root = ./.;\n\
            \x20   };\n",
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(keys: &[&str]) -> Vec<Declared> {
        keys.iter()
            .map(|key| Declared {
                key: (*key).to_owned(),
                line: None,
            })
            .collect()
    }

    #[test]
    fn the_file_carries_names_and_reads_back() {
        let written = text(
            "demo \"quoted\"",
            "alice",
            "age1example",
            &declared(&["DATABASE_URL", "NodeEnv"]),
        );
        assert_eq!(
            written,
            "[project]\nname = 'demo \"quoted\"'\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"age1example\"\n\n[profiles.default]\n\
             DATABASE_URL = {}\nnodeenv = { variable = \"NodeEnv\" }\n"
        );
        assert!(declaration_file::parse(&written).is_ok());
    }

    #[test]
    fn names_are_judged_before_anything_is_written() {
        assert!(refuse_bad_name("alice").is_ok());
        assert!(refuse_bad_name("Alice Smith").is_err());
        assert!(is_name(&entry_name("API_KEY")));
        assert!(!is_name(&entry_name("_X")));
    }
}
