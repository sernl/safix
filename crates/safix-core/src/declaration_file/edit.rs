//! The one writer of a declaration file: inserting declarations in place.
//!
//! Kept apart from the reader so that reading needs no writer. An insertion
//! edits the parsed document rather than the text, wherever and however the
//! profile's table is written, and every byte it does not insert is the
//! operator's own. A file is replaced only after the edited text has been
//! loaded by the same reader every run uses, so an insertion cannot leave a
//! file the resolver refuses.

mod change;
#[cfg(test)]
mod properties;
mod removal;
pub(crate) use removal::remove_person;
mod splice;
mod target;

pub(crate) use change::Change;
pub(crate) use splice::{
    add_member, add_recipient, add_user, custody, insert, recovery_key, remove_member, rotation,
};
pub(crate) use target::{Target, atomic_write, fresh};

use std::path::Path;

use toml_edit::{DocumentMut, InlineTable, Item, Table, Value};

use super::{FILE_NAME, load};
use crate::{Error, Result};

/// Missing tools must be discovered before a declaration, identity or card changes.
pub(crate) fn require_program(program: &Path) -> Result<()> {
    let runnable = |path: &Path| {
        path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
    };
    let found = if program.as_os_str().as_encoded_bytes().contains(&b'/') {
        runnable(program)
    } else {
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|directory| runnable(&directory.join(program)))
        })
    };
    if found {
        return Ok(());
    }
    Err(Error::CommandUnavailable {
        command: program.display().to_string(),
        reason: "not found or not executable".to_owned(),
        status: 127,
    })
}

/// Parse a declaration file's text for editing.
///
/// # Errors
///
/// Every refusal of [`super::parse`]: a file the reader refuses is not one
/// to edit.
pub fn document(text: &str) -> Result<DocumentMut> {
    super::parse(text)?;
    text.parse::<DocumentMut>()
        .map_err(|error| Error::DeclarationFileUnparsable {
            file: FILE_NAME.to_owned(),
            line: 1,
            column: 1,
            message: error.message().trim_end().to_owned(),
        })
}

/// Add `key = { description = "...", held_by = "..." }` to
/// `[profiles.<profile>]`, creating the table when it does not exist.
///
/// `holder` is written only when given: with exactly one person declared,
/// that person holds every entry and the file need not say so.
///
/// # Errors
///
/// [`Error::DeclarationInvalid`] when the profile already declares `key`, or
/// when `profiles` or the profile is written as something other than a table.
pub fn insert_declaration(
    document: &mut DocumentMut,
    profile: &str,
    key: &str,
    description: &str,
    holder: Option<&str>,
) -> Result<()> {
    let table = format!("profiles.{profile}");
    let invalid = |rule: String| Error::DeclarationInvalid {
        file: FILE_NAME.to_owned(),
        table: table.clone(),
        rule,
    };
    let root = document.as_table_mut();
    if !root.contains_key("profiles") {
        let mut profiles = Table::new();
        profiles.set_implicit(true);
        root.insert("profiles", Item::Table(profiles));
    }
    let profiles = root
        .get_mut("profiles")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| invalid("profiles is not a table".to_owned()))?;
    if !profiles.contains_key(profile) {
        profiles.insert(profile, Item::Table(Table::new()));
    }
    let entries = profiles
        .get_mut(profile)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| invalid("the profile is not a table".to_owned()))?;
    if entries.contains_key(key) {
        return Err(invalid(format!("{key} is already declared")));
    }
    let mut declaration = InlineTable::new();
    declaration.insert("description", Value::from(description));
    if let Some(holder) = holder {
        declaration.insert("held_by", Value::from(holder));
    }
    entries.insert(key, Item::Value(Value::InlineTable(declaration)));
    Ok(())
}

/// Replace the declaration file at `path` with `text`, but only once the
/// same reader every run uses has loaded `text` from beside it.
///
/// The candidate is written next to the file, so its `extends` resolve as the
/// file's do, under a name that reads as the file's own in a refusal. Both are
/// walked from the repository root first when they sit under it, so a link
/// planted at either name, or above it, is refused rather than written
/// through; a file named from outside the repository was named by the
/// operator.
///
/// # Errors
///
/// [`Error::StoragePathUnwalkable`], every refusal of [`load`], and
/// [`Error::FileUnwritable`]; on either of the last two the file in place is
/// unchanged and the candidate removed.
pub fn write_checked(path: &Path, text: &str, repository_root: &Path) -> Result<()> {
    let directory = path.parent().unwrap_or(repository_root);
    let candidate = directory.join(format!("{FILE_NAME}.proposed"));
    for target in [path, candidate.as_path()] {
        if let Ok(relative) = target.strip_prefix(repository_root)
            && let Some(relative) = relative.to_str()
        {
            crate::workspace::beneath(repository_root, relative, false)?;
        }
    }
    let unwritable = |cause| Error::FileUnwritable {
        path: candidate.display().to_string(),
        cause,
    };
    std::fs::write(&candidate, text).map_err(unwritable)?;
    let checked = load(&candidate, repository_root).and_then(|_| {
        std::fs::rename(&candidate, path).map_err(|cause| Error::FileUnwritable {
            path: path.display().to_string(),
            cause,
        })
    });
    if checked.is_err() {
        let _ = std::fs::remove_file(&candidate);
    }
    checked
}

#[cfg(test)]
mod insert {
    use super::*;

    const FILE: &str = "\
# The project's secrets.
[project]
name = \"demo\"   # shown in reports
revision = \"1.0\"

[users.alice]
recipient = \"age1example\"

[profiles.default]
# The database.
DATABASE_URL = { description = \"database\" }

ZEBRA = {}   # out of order on purpose
API_KEY = {}
";

    fn inserted(text: &str, key: &str, holder: Option<&str>) -> String {
        let mut edited = text.parse::<DocumentMut>().expect("parses");
        insert_declaration(&mut edited, "default", key, "imported from .env", holder)
            .expect("inserted");
        edited.to_string()
    }

    #[test]
    fn only_the_inserted_line_differs() {
        let edited = inserted(FILE, "STRIPE_KEY", None);
        assert_eq!(
            edited,
            format!("{FILE}STRIPE_KEY = {{ description = \"imported from .env\" }}\n")
        );
    }

    #[test]
    fn a_holder_is_written_when_given() {
        let edited = inserted(FILE, "NodeEnv", Some("bob"));
        assert!(
            edited.ends_with(
                "NodeEnv = { description = \"imported from .env\", held_by = \"bob\" }\n"
            ),
            "{edited}"
        );
    }

    #[test]
    fn an_inline_and_a_dotted_profile_take_the_entry() {
        let inline = "[profiles]\ndefault = { A = {} }\n";
        let edited = inserted(inline, "B", None);
        assert!(
            edited.contains("A = {}") && edited.contains("B = { description"),
            "{edited}"
        );
        let dotted = "profiles.default.A = {}\n";
        let edited = inserted(dotted, "B", None);
        assert!(edited.starts_with("profiles.default.A = {}\n"), "{edited}");
        assert!(edited.contains("B = { description"), "{edited}");
        assert!(edited.parse::<DocumentMut>().is_ok());
        assert!(document("[project\n").is_err());
    }

    #[test]
    fn a_missing_profile_is_created_and_an_existing_key_refused() {
        let edited = inserted("[project]\nname = \"x\"\n", "A", None);
        assert!(edited.contains("[profiles.default]\nA = {"), "{edited}");
        let mut again = FILE.parse::<DocumentMut>().expect("parses");
        let refusal =
            insert_declaration(&mut again, "default", "API_KEY", "x", None).expect_err("refused");
        assert!(refusal.to_string().contains("API_KEY is already declared"));
    }
}
