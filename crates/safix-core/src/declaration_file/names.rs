//! The two spellings a declaration key may take, and the names each yields.
//!
//! A key spelled like an environment variable keeps that spelling as its
//! variable and is lowercased into an entry name; a key spelled like a safix
//! name keeps that spelling as its entry name and is uppercased into a variable.
//! Either way one key yields one entry name and one variable, and every
//! collision between them is a refusal rather than a precedence.

/// The pattern every user, anchor, entry, profile and scope name matches.
pub(crate) const NAME_PATTERN: &str = "[a-z0-9][a-z0-9_-]*";

/// The separator between an entry name and a profile in a placement name.
pub(crate) const PROFILE_SEPARATOR: &str = "--";

/// Whether `text` is a safix name: `[a-z0-9][a-z0-9_-]*`.
pub(crate) fn is_name(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Whether `text` is spelled like an environment variable: `[A-Z][A-Z0-9_]*`.
pub(crate) fn is_environment_shaped(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        && characters.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Whether `text` may name a variable in a process environment.
pub(crate) fn is_variable(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The entry name and the variable one declaration key yields, or `None` when
/// the key is neither spelling or yields an entry name a placement cannot use.
pub(crate) fn of_key(key: &str) -> Option<(String, String)> {
    let (entry, variable) = if is_environment_shaped(key) {
        (key.to_ascii_lowercase(), key.to_owned())
    } else if is_name(key) {
        (key.to_owned(), key.to_ascii_uppercase().replace('-', "_"))
    } else {
        return None;
    };
    (!entry.contains(PROFILE_SEPARATOR) && !entry.ends_with('-')).then_some((entry, variable))
}

/// The entry name a key reaches, for a reference to a declaration by key.
pub(crate) fn entry_of(key: &str) -> Option<String> {
    of_key(key).map(|(entry, _)| entry)
}

/// The name a profile's copy of an entry is placed under.
pub(crate) fn placement_name(entry: &str, profile: &str) -> String {
    if profile == super::DEFAULT_PROFILE {
        entry.to_owned()
    } else {
        format!("{entry}{PROFILE_SEPARATOR}{profile}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_env_shaped_key_lowercases() {
        assert_eq!(
            of_key("DATABASE_URL"),
            Some(("database_url".to_owned(), "DATABASE_URL".to_owned()))
        );
    }

    #[test]
    fn a_safix_shaped_key_uppercases_its_variable() {
        assert_eq!(
            of_key("api-token"),
            Some(("api-token".to_owned(), "API_TOKEN".to_owned()))
        );
    }

    #[test]
    fn a_key_of_neither_spelling_yields_nothing() {
        for key in ["Database", "db.url", "", "-x", "_X", "a/b", "../x"] {
            assert_eq!(of_key(key), None, "{key}");
        }
    }

    #[test]
    fn the_profile_separator_is_reserved() {
        assert_eq!(of_key("api--token"), None);
        assert_eq!(of_key("token-"), None);
    }

    #[test]
    fn the_default_profile_places_under_the_bare_entry() {
        assert_eq!(placement_name("api-token", "default"), "api-token");
        assert_eq!(
            placement_name("api-token", "production"),
            "api-token--production"
        );
    }
}
