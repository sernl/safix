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
    origin(workspace.root(), workspace.declaration_source())
}

pub fn origin(root: &std::path::Path, source: &DeclarationSource) -> Declaration {
    let relative = |path: &std::path::Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    };
    match source {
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
    /// How a run asks for the value while none is stored, where the
    /// declaration has it ask.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<&'static str>,
}

/// One entry a run asks for each time and nothing stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Asked {
    /// Its name.
    pub name: String,
    /// The profile that declares it.
    pub profile: String,
    /// How it is asked for.
    pub prompt: &'static str,
    /// Whether a run is refused when it is answered with nothing.
    pub required: bool,
    /// Its description, where one is declared.
    pub description: Option<String>,
    /// The environment variable it is delivered as.
    pub variable: String,
    /// The scopes that name it, in name order.
    pub scopes: Vec<String>,
}

/// The entries nothing stores, of `profile` alone or of every profile.
#[must_use]
pub fn asked(declared: &model::Contract, profile: Option<&str>) -> Vec<Asked> {
    declared
        .profiles
        .iter()
        .filter(|(name, _)| profile.is_none_or(|wanted| wanted == name.as_str()))
        .flat_map(|(profile, entries)| {
            entries
                .iter()
                .filter(|(_, entry)| !entry.stored)
                .map(|(name, entry)| Asked {
                    name: name.clone(),
                    profile: profile.clone(),
                    prompt: entry.prompt_kind().as_str(),
                    required: entry.required,
                    description: entry.description.clone(),
                    variable: entry.variable.clone(),
                    scopes: scopes_of(declared, name),
                })
        })
        .collect()
}

/// The scopes that name `entry`, in name order.
fn scopes_of(declared: &model::Contract, entry: &str) -> Vec<String> {
    declared
        .scopes
        .iter()
        .filter(|(_, entries)| entries.iter().any(|listed| listed == entry))
        .map(|(scope, _)| scope.clone())
        .collect()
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
            prompt: None,
        };
    };
    Contract {
        required: entry.required,
        description: entry.description.clone(),
        variable: entry.variable.clone(),
        scopes: scopes_of(declared, key),
        prompt: entry.prompt.is_some().then(|| entry.prompt_kind().as_str()),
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
