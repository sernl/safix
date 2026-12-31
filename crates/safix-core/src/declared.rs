//! Where a workspace's declarations are written, in the words a message uses
//! to send its reader there.
//!
//! A remedy that says "declare it in flake.safix.users" is wrong for a project
//! that declares in `safix.toml`, and the reverse; every message that names a
//! declaration's location asks this type rather than spelling one.

/// The place a workspace's declarations are written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Declared {
    /// Nix declarations under `flake.safix`, in a flake or a nix entry.
    #[default]
    Flake,
    /// A declaration file, by its path relative to the repository root.
    File(String),
}

impl Declared {
    /// Where users are declared.
    #[must_use]
    pub fn users(&self) -> String {
        match self {
            Self::Flake => String::from("flake.safix.users"),
            Self::File(file) => format!("the [users] tables of {file}"),
        }
    }

    /// Where one user is declared.
    #[must_use]
    pub fn user(&self, user: &str) -> String {
        match self {
            Self::Flake => format!("flake.safix.users.{user}"),
            Self::File(file) => format!("[users.{user}] in {file}"),
        }
    }

    /// Where to declare a pending machine's recipient.
    #[must_use]
    pub fn machine_recipient(&self, machine: &str) -> String {
        match self {
            Self::Flake => format!("flake.safix.machines.{machine}.recipient"),
            Self::File(file) => format!("recipient in [machines.{machine}] in {file}"),
        }
    }

    /// Where one entry more than one person may hold is declared.
    #[must_use]
    pub fn entry(&self, name: &str) -> String {
        match self {
            Self::Flake => format!("flake.safix.catalogue.{name}"),
            Self::File(file) => format!("the declaration of '{name}' in {file}"),
        }
    }

    /// Where a secret is declared, as a remedy asking for a declaration.
    #[must_use]
    pub fn secrets(&self) -> String {
        match self {
            Self::Flake => String::from("flake.safix.users"),
            Self::File(file) => format!("a [profiles.<profile>] table of {file}"),
        }
    }

    /// The field of an entry that names its recovery keys.
    #[must_use]
    pub const fn recoverable_by(&self) -> &'static str {
        match self {
            Self::Flake => "recoverableBy",
            Self::File(_) => "recoverable_by",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declaration_file_is_named_by_its_tables() {
        let file = Declared::File(String::from("safix.toml"));
        assert_eq!(file.user("alice"), "[users.alice] in safix.toml");
        assert_eq!(Declared::Flake.user("alice"), "flake.safix.users.alice");
        assert!(!file.users().contains("flake.safix"));
        assert!(!file.entry("token").contains("flake.safix"));
        assert!(!file.secrets().contains("flake.safix"));
    }
}
