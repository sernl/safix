//! What a report says about where its declarations came from, and what the
//! selected profile's contract declares for each entry.
//!
//! The one place a report reads those facts, so the source of them can change
//! without any document changing shape.

use serde::Serialize;

use safix_core::{DeclarationSource, Workspace, model};

/// Where the declarations a report judged came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Declaration {
    /// `flake`, `nix-entry` or `declaration-file`.
    pub source: &'static str,
    /// The source's path, relative to the repository root where it is under
    /// it; `.` for the repository's own flake.
    pub path: String,
}

impl Declaration {
    /// Where these declarations are written, as a message names it.
    #[must_use]
    pub fn declared(&self) -> safix_core::declared::Declared {
        if self.source == "declaration-file" {
            safix_core::declared::Declared::File(self.path.clone())
        } else {
            safix_core::declared::Declared::Flake
        }
    }
}

/// The declaration source a workspace evaluates.
#[must_use]
pub fn declaration(workspace: &Workspace) -> Declaration {
    let relative = |path: &std::path::Path| {
        path.strip_prefix(workspace.root())
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    };
    match workspace.declaration_source() {
        DeclarationSource::Flake { .. } => Declaration {
            source: "flake",
            path: String::from("."),
        },
        DeclarationSource::NixEntry { path } => Declaration {
            source: "nix-entry",
            path: relative(path),
        },
        DeclarationSource::DeclarationFile { path } => Declaration {
            source: "declaration-file",
            path: relative(path),
        },
    }
}

/// The selected profile's name.
#[must_use]
pub fn profile(workspace: &Workspace) -> String {
    workspace.profile().to_owned()
}

/// What the selected profile's contract declares for one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Contract {
    /// Whether the profile requires a value.
    pub required: bool,
    /// The entry's description, where one is declared.
    pub description: Option<String>,
    /// The environment variable the entry is delivered as.
    pub variable: String,
    /// The scopes that name the entry, in name order.
    pub scopes: Vec<String>,
}

/// The contract of the placement `name` under `profile`.
///
/// A placement is matched to the declaration whose key it is in the default
/// profile, or whose placement it is in another. A placement no declaration
/// names — every placement when the declarations are not a declaration file,
/// whose contract is empty — takes the defaults: required, no description, a
/// variable derived from its name, and no scope. A declared `default` is never
/// read here, so no document can carry one.
#[must_use]
pub fn contract(declared: &model::Contract, profile: &str, name: &str) -> Contract {
    let found = declared.profiles.get(profile).and_then(|entries| {
        entries.get_key_value(name).or_else(|| {
            entries
                .iter()
                .find(|(_, entry)| entry.placement.as_deref() == Some(name))
        })
    });
    let Some((key, entry)) = found else {
        return Contract {
            required: true,
            description: None,
            variable: variable_of(name),
            scopes: Vec::new(),
        };
    };
    Contract {
        required: entry.required,
        description: entry.description.clone(),
        variable: entry.variable.clone(),
        scopes: declared
            .scopes
            .iter()
            .filter(|(_, entries)| entries.contains(key))
            .map(|(scope, _)| scope.clone())
            .collect(),
    }
}

/// The variable an entry name is delivered as: upper case, `-` written `_`.
#[must_use]
pub fn variable_of(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character == '-' {
                '_'
            } else {
                character.to_ascii_uppercase()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_is_the_name_upper_cased_with_underscores() {
        assert_eq!(variable_of("db-url"), "DB_URL");
        assert_eq!(variable_of("api_token2"), "API_TOKEN2");
    }
}
