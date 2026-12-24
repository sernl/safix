//! The operator's Dashlane vault, read through `dcli`, and the whole of how
//! `sync` and `audit` reach it.
//!
//! # The contract
//!
//! Read out of the Dashlane CLI's source at 6.2652.0
//! (<https://github.com/Dashlane/dashlane-cli>, `src/commands/index.ts`,
//! `src/command-handlers/passwords.ts`, `status.ts`,
//! `src/utils/filterCredentials.ts`) and its published reference
//! (<https://cli.dashlane.com/personal/vault>):
//!
//! - `dcli status` prints `Logged in: Yes|No` and, when logged in,
//!   `Locked: Yes|No`; a locked vault asks for the master password on every
//!   read.
//! - `dcli sync` pulls the vault from Dashlane.
//! - `dcli password --output json title=<t>` prints every credential whose
//!   title contains `<t>`, ignoring case, as a JSON array of objects carrying
//!   `title`, `login`, `password`, `url` and `note`; with no filter it prints
//!   them all.
//!
//! # Read only
//!
//! `dcli` has no command that creates or changes a credential, so the store
//! is only ever read: a mapping in any mode that writes it is refused when the
//! store is opened, and the declaration refuses it at evaluation.

use std::cell::RefCell;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{
    Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields,
};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::manager::{self, Concealed};
use crate::secret::Secret;

/// The target word `sync` and `audit` name this store by.
pub const TARGET: &str = "dashlane";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "Dashlane";

/// The environment variable that names the store's own command.
pub const DCLI_OVERRIDE: &str = "SAFIX_DCLI";

/// What the operator runs to sign in, or to pull the vault again.
pub const SIGN_IN: &str = "dcli sync";

/// What the operator runs so reads stop asking for the master password.
pub const UNLOCK: &str = "dcli configure save-master-password true";

/// The one mode a read-only store carries.
pub const MODE: &str = "dashlane-to-safix";

/// Why every other mode is refused.
pub const READ_ONLY: &str =
    "dcli has no command that creates or changes a credential, so safix only ever reads Dashlane";

/// What this transport carries, per field: reads only.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`DCLI_OVERRIDE`] names, or `dcli`.
#[must_use]
pub fn dcli() -> PathBuf {
    named(DCLI_OVERRIDE, "dcli")
}

#[derive(Deserialize)]
struct Credential {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    password: Option<Concealed>,
    #[serde(default)]
    login: Option<Concealed>,
    #[serde(default)]
    url: Option<Concealed>,
    #[serde(default)]
    note: Option<Concealed>,
}

#[derive(Deserialize)]
struct Titled {
    #[serde(default)]
    title: Option<String>,
}

/// The vault, for the length of one run.
pub struct Dashlane {
    program: PathBuf,
    titles: RefCell<Option<Vec<String>>>,
}

impl Default for Dashlane {
    fn default() -> Self {
        Self::new()
    }
}

impl Dashlane {
    /// The vault, not yet asked anything.
    #[must_use]
    pub fn new() -> Self {
        Self {
            program: dcli(),
            titles: RefCell::new(None),
        }
    }

    /// Refuse every mode that would write the store, before anything is asked.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerModeRefused`] for any mode but [`MODE`].
    pub fn admit(mapping: &str, mode: &str) -> Result<()> {
        if mode == MODE {
            return Ok(());
        }
        Err(Error::ManagerModeRefused {
            store: STORE,
            mapping: mapping.to_owned(),
            mode: mode.to_owned(),
            why: READ_ONLY,
        })
    }

    /// The session check and the refresh, once per run and before any side
    /// is read.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerUnavailable`], [`Error::ManagerSignedOut`] or
    /// [`Error::ManagerRefreshFailed`].
    pub fn preflight(&self) -> Result<()> {
        let status = self.invoke(&["status"])?;
        let said = String::from_utf8_lossy(&status.stdout);
        let signed_out = |remedy: &str| Error::ManagerSignedOut {
            store: STORE,
            remedy: remedy.to_owned(),
            output: said.trim().to_owned(),
        };
        if !status.status.success() || !said.lines().any(|line| line.trim() == "Logged in: Yes") {
            return Err(signed_out(SIGN_IN));
        }
        if !said.lines().any(|line| line.trim() == "Locked: No") {
            return Err(signed_out(UNLOCK));
        }
        let synced = self.invoke(&["sync"])?;
        if !synced.status.success() {
            return Err(Error::ManagerRefreshFailed {
                store: STORE,
                remedy: SIGN_IN.to_owned(),
                output: manager::trimmed(&synced.stderr),
            });
        }
        Ok(())
    }

    fn invoke(&self, arguments: &[&str]) -> Result<std::process::Output> {
        manager::run(&self.program, arguments, &[], None).map_err(|cause| {
            Error::ManagerUnavailable {
                store: STORE,
                target: TARGET,
                program: self.program.display().to_string(),
                variable: DCLI_OVERRIDE,
                cause,
            }
        })
    }

    fn printed(&self, id: &str, arguments: &[&str]) -> Result<Zeroizing<Vec<u8>>> {
        let finished = self.invoke(arguments)?;
        let printed = Zeroizing::new(finished.stdout);
        if !finished.status.success() {
            return Err(failed(id, arguments, manager::trimmed(&finished.stderr)));
        }
        Ok(printed)
    }
}

impl Endpoint for Dashlane {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn read(&self, id: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let filter = format!("title={id}");
        let arguments = ["password", "--output", "json", filter.as_str()];
        let printed = self.printed(id, &arguments)?;
        let found: Vec<Credential> = serde_json::from_slice(&printed).map_err(|cause| {
            failed(
                id,
                &arguments,
                format!("its output did not parse as the documented JSON: {cause}"),
            )
        })?;
        let mut exact: Vec<Credential> = found
            .into_iter()
            .filter(|credential| credential.title.as_deref() == Some(id))
            .collect();
        if exact.len() > 1 {
            return Err(Error::ManagerItemAmbiguous {
                store: STORE,
                address: id.to_owned(),
                why: format!("the vault holds {} credentials with that title", exact.len()),
            });
        }
        let Some(credential) = exact.pop() else {
            return Ok(None);
        };
        let keep = |wanted: bool, field: Option<Concealed>| {
            if wanted { manager::held(field) } else { None }
        };
        Ok(Some(Reading {
            record: Record {
                value: credential.password.map(|held| held.0).filter(|value| !value.is_empty()),
                fields: ResolvedFields {
                    username: keep(declared.username.is_some(), credential.login),
                    url: keep(declared.url.is_some(), credential.url),
                    notes: keep(declared.notes.is_some(), credential.note),
                    tags: Vec::new(),
                },
            },
            memory: None,
        }))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn write(
        &mut self,
        id: &str,
        _record: &Record,
        _existing: Existing,
        _memory: Option<&Secret>,
    ) -> Result<()> {
        Err(read_only(id))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn remember(&mut self, id: &str, _memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        Err(read_only(id))
    }

    fn list(&self) -> Result<Vec<String>> {
        if let Some(held) = self.titles.borrow().as_ref() {
            return Ok(held.clone());
        }
        let arguments = ["password", "--output", "json"];
        let printed = self.printed("", &arguments)?;
        let all: Vec<Titled> = serde_json::from_slice(&printed).map_err(|cause| {
            failed(
                "",
                &arguments,
                format!("its output did not parse as the documented JSON: {cause}"),
            )
        })?;
        let titles: Vec<String> = all
            .into_iter()
            .filter_map(|credential| credential.title.filter(|title| !title.is_empty()))
            .collect();
        *self.titles.borrow_mut() = Some(titles.clone());
        Ok(titles)
    }

    fn absent(&self, mapping: &str, id: &str, mode: &'static str, existing: Existing) -> Error {
        Error::ManagerItemAbsent {
            store: STORE,
            target: TARGET,
            mapping: mapping.to_owned(),
            address: id.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::ManagerItemAmbiguous { .. })
    }

    fn failed(&self, id: &str, output: String) -> Error {
        failed(id, &["<the safix write path>"], output)
    }
}

fn read_only(id: &str) -> Error {
    Error::ManagerChangeRefused {
        store: STORE,
        address: id.to_owned(),
        why: READ_ONLY,
        instead: format!("Change the credential in a Dashlane app, then run: safix sync {TARGET}"),
    }
}

fn failed(id: &str, arguments: &[&str], output: String) -> Error {
    Error::ManagerCommandFailed {
        store: STORE,
        address: id.to_owned(),
        arguments: arguments.join(" "),
        output,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reading_mode_is_admitted() {
        assert!(Dashlane::admit("m", MODE).is_ok());
        for mode in ["safix-to-dashlane", "two-way", "backup"] {
            assert!(matches!(
                Dashlane::admit("m", mode),
                Err(Error::ManagerModeRefused { .. })
            ));
        }
    }

    #[test]
    fn a_credential_parses_with_its_value_concealed() {
        let printed = br#"[{"title":"grafana","login":"alice","password":"p\nq","url":"","note":"n","id":"x"}]"#;
        let found: Vec<Credential> = serde_json::from_slice(printed).unwrap();
        let value = found[0].password.as_ref().unwrap();
        assert!(value.0.equals(&Secret::read_from(&mut "p\nq".as_bytes()).unwrap()));
    }
}
