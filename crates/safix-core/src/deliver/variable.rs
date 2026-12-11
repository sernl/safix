//! The environment variable each delivered entry is placed under.
//!
//! The name comes from the contract, which `toml-declarations` fills: a
//! declaration's `variable` override, an environment-shaped key verbatim, or the
//! entry name uppercased with `-` written `_`. A placement with no declaration
//! file gets the last of those from [`derived`].
//!
//! Some names are refused whatever their source. A value delivered as
//! `LD_PRELOAD`, `BASH_ENV` or `NODE_OPTIONS` is not data the child reads but code
//! the dynamic loader, the shell or an interpreter runs or searches by, so
//! selecting the entry would select what the child executes. [`refused_variable`]
//! is the one predicate for that; `init` and `import` call it too, so that a
//! declaration they write is never one `run` refuses.

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// Names the dynamic loader, a POSIX shell or a common interpreter treats as
/// code or as a search path, refused as a delivered variable.
pub const RESERVED_VARIABLES: &[&str] = &[
    "BASHOPTS",
    "BASH_ENV",
    "CDPATH",
    "ENV",
    "GIT_EXEC_PATH",
    "GIT_SSH_COMMAND",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "NODE_OPTIONS",
    "PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PROMPT_COMMAND",
    "PS4",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYLIB",
    "RUBYOPT",
    "SHELLOPTS",
];

/// Prefixes refused as a delivered variable: the dynamic loaders' own
/// variables, bash's exported functions, and safix's own namespace.
pub const RESERVED_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "SAFIX_"];

/// Whether `name` is refused as a delivered variable: outside
/// `[A-Za-z_][A-Za-z0-9_]*`, on [`RESERVED_VARIABLES`], or under one of
/// [`RESERVED_PREFIXES`].
#[must_use]
pub fn refused_variable(name: &str) -> bool {
    refusal(name).is_some()
}

/// Why `name` is refused as a delivered variable, or `None` when it is not.
#[must_use]
pub fn refusal(name: &str) -> Option<&'static str> {
    if !is_variable(name) {
        Some("that is not a variable name, which matches [A-Za-z_][A-Za-z0-9_]*")
    } else if name.starts_with("SAFIX_") {
        Some("safix's own variables are not delivered")
    } else if RESERVED_VARIABLES.contains(&name)
        || RESERVED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        Some("the dynamic loader, a shell or an interpreter treats it as code or a search path")
    } else {
        None
    }
}

/// Whether `name` is spelled as a process environment variable.
fn is_variable(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The variable an entry with no declared one is delivered under: the entry
/// name uppercased, with `-` written `_`.
#[must_use]
pub fn derived(entry: &str) -> String {
    entry.to_ascii_uppercase().replace('-', "_")
}

/// Refuse every selected entry whose variable is refused, then every pair of
/// entries sharing one variable.
///
/// Called with the selection's `(entry, variable)` pairs before anything is
/// decrypted, so a refusal here costs no use of an identity.
///
/// # Errors
///
/// [`Error::VariableRefused`] naming the first refused entry and its variable,
/// and [`Error::VariableCollision`] naming the variable and every entry reaching
/// it.
pub fn check<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<()> {
    let mut by_variable: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (entry, variable) in pairs {
        if let Some(reason) = refusal(variable) {
            return Err(Error::VariableRefused {
                entry: entry.to_owned(),
                variable: variable.to_owned(),
                reason,
            });
        }
        by_variable.entry(variable).or_default().push(entry);
    }
    if let Some((variable, entries)) = by_variable
        .into_iter()
        .find(|(_, entries)| entries.len() > 1)
    {
        return Err(Error::VariableCollision {
            variable: variable.to_owned(),
            entries: entries.into_iter().map(str::to_owned).collect(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Drill: deleting "BASH_ENV" from RESERVED_VARIABLES turns
    // `every_reserved_name_is_refused` red.
    #[test]
    fn every_reserved_name_is_refused() {
        for name in RESERVED_VARIABLES {
            assert!(refused_variable(name), "{name} must be refused");
        }
        assert!(refused_variable("BASH_ENV"));
    }

    #[test]
    fn every_reserved_prefix_is_refused() {
        for name in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_FUNC_x%%",
            "SAFIX_ENTRY",
        ] {
            assert!(refused_variable(name), "{name} must be refused");
        }
    }

    #[test]
    fn an_ordinary_variable_is_admitted() {
        for name in ["API_TOKEN", "NodeEnv", "_private", "DATABASE_URL"] {
            assert!(!refused_variable(name), "{name} must be admitted");
        }
    }

    #[test]
    fn a_name_that_is_not_a_variable_is_refused() {
        for name in ["", "1PASSWORD_TOKEN", "A-B", "A B", "Ä"] {
            assert!(refused_variable(name), "{name:?} must be refused");
        }
    }

    #[test]
    fn the_derived_name() {
        assert_eq!(derived("grafana-admin-password"), "GRAFANA_ADMIN_PASSWORD");
        assert_eq!(derived("1password-token"), "1PASSWORD_TOKEN");
        assert!(refused_variable(&derived("1password-token")));
    }

    #[test]
    fn a_collision_names_both_entries() {
        let error = check([("foo-bar", "FOO_BAR"), ("foo_bar", "FOO_BAR")]);
        assert!(matches!(
            error,
            Err(Error::VariableCollision { ref variable, ref entries })
                if variable == "FOO_BAR" && entries == &["foo-bar", "foo_bar"]
        ));
    }

    #[test]
    fn a_refused_variable_names_its_entry() {
        let error = check([("path", "PATH")]);
        assert!(matches!(
            error,
            Err(Error::VariableRefused { ref entry, .. }) if entry == "path"
        ));
    }
}
