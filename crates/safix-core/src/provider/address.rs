//! From a provider URI and an address to one entry of one holder.
//!
//! The URI names the holder and nothing else. A convention address is
//! compiled through the declarations: its profile selects the contract
//! profile, its project must be the declared one when one is declared, and its
//! key is the variable an entry is delivered as. A native address names the
//! entry directly. Either way the answer is an entry the holder holds, a key
//! nobody declared (`missing`), or a refusal.

use std::collections::BTreeMap;

use super::{Kind, ProtocolError, SCHEME};
use crate::declaration_file::DEFAULT_PROFILE;
use crate::deliver::{self, Deliverable};
use crate::workspace::Workspace;

use super::request::Address;
use super::response::refusal;

/// The holder a URI names: `None` for `safix://`, the default user.
///
/// # Errors
///
/// Anything but `safix://` or `safix://<holder>` with a plain holder name:
/// a path, a query, a fragment, userinfo, a port or a percent-escape.
pub(super) fn holder(uri: &str) -> Result<Option<String>, ProtocolError> {
    let rest = uri
        .strip_prefix(SCHEME)
        .and_then(|rest| rest.strip_prefix("://"))
        .ok_or(ProtocolError::new(
            Kind::InvalidParams,
            "the URI is not safix://<holder>",
        ))?;
    if rest.is_empty() {
        return Ok(None);
    }
    let plain = rest.len() <= 256
        && rest
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || matches!(char, '-' | '_' | '.'))
        && rest != "."
        && rest != "..";
    if plain {
        Ok(Some(rest.to_owned()))
    } else {
        Err(ProtocolError::new(
            Kind::InvalidParams,
            "the URI is not safix://<holder>",
        ))
    }
}

/// What an address resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Resolved {
    /// An entry the holder holds, with the placement its value is stored
    /// under.
    Entry {
        /// The entry name, the only coordinate safix reports.
        name: String,
        /// The placement name.
        placement: String,
    },
    /// Nothing is declared under the address.
    Missing,
}

const DERIVED: ProtocolError = ProtocolError::new(
    Kind::InvalidParams,
    "the entry is derived from other entries and has no stored value",
);
const NOT_STORED: ProtocolError = ProtocolError::new(
    Kind::InvalidParams,
    "safix::entry_not_stored: safix run asks for the entry each time and nothing keeps it",
);
const NOT_HELD: ProtocolError = ProtocolError::new(Kind::PermissionDenied, "safix::unknown_name");

/// The profile a request names, refused unless it is the default or declared.
fn profile_in<'a>(workspace: &Workspace, profile: &'a str) -> Result<&'a str, ProtocolError> {
    let contract = workspace.contract().map_err(|error| refusal(&error))?;
    if profile == DEFAULT_PROFILE || contract.profiles.contains_key(profile) {
        Ok(profile)
    } else {
        Err(ProtocolError::new(
            Kind::InvalidParams,
            "safix::unknown_profile",
        ))
    }
}

/// Every entry the holder can be served under `profile`.
fn served(
    workspace: &Workspace,
    holder: &str,
    profile: &str,
) -> Result<BTreeMap<String, Deliverable>, ProtocolError> {
    // An intermediary is generated to be read by other generators and
    // composed values, and is delivered to nothing, a provider included.
    deliver::deliverable_in(workspace, holder, profile)
        .map(|all| {
            all.into_iter()
                .filter(|(_, deliverable)| !deliverable.intermediary())
                .collect()
        })
        .map_err(|error| refusal(&error))
}

/// Whether anybody's declarations answer to `matches`: a contract entry in
/// `profile`, or a placement of any user no contract entry covers.
fn declared_for_anyone(
    workspace: &Workspace,
    profile: &str,
    matches: impl Fn(&str, &str) -> bool,
) -> Result<bool, ProtocolError> {
    let contract = workspace.contract().map_err(|error| refusal(&error))?;
    let placements = workspace.placements().map_err(|error| refusal(&error))?;
    let in_contract = contract.profiles.get(profile).is_some_and(|entries| {
        entries
            .iter()
            .any(|(name, entry)| matches(name, &entry.variable))
    });
    if in_contract {
        return Ok(true);
    }
    let covered = |name: &str| {
        contract
            .profiles
            .values()
            .flat_map(|entries| entries.values())
            .any(|entry| entry.placement.as_deref() == Some(name))
    };
    Ok(placements.users().any(|user| {
        placements.held_by(user).is_some_and(|held| {
            held.keys()
                .any(|name| !covered(name) && matches(name, &deliver::variable::derived(name)))
        })
    }))
}

fn entry(name: &str, deliverable: &Deliverable) -> Result<Resolved, ProtocolError> {
    if deliverable.unstored {
        return Err(NOT_STORED);
    }
    deliverable
        .placement
        .clone()
        .map(|placement| Resolved::Entry {
            name: name.to_owned(),
            placement,
        })
        .ok_or(DERIVED)
}

/// Resolve `address` for `holder`; `session_profile` is the profile a native
/// address is read in.
///
/// # Errors
///
/// An undeclared profile or another project (`invalid_params`), a key two
/// entries are delivered as (`conflict`), a declared entry the holder does not
/// hold (`permission_denied`), a derived entry (`invalid_params`), or whatever
/// reading the declarations refuses.
pub(super) fn resolve(
    workspace: &Workspace,
    holder: &str,
    session_profile: Option<&str>,
    address: &Address,
) -> Result<Resolved, ProtocolError> {
    match address {
        Address::Convention {
            project,
            profile,
            key,
        } => {
            let contract = workspace.contract().map_err(|error| refusal(&error))?;
            if contract
                .project
                .as_ref()
                .is_some_and(|declared| declared.name != *project)
            {
                return Err(ProtocolError::new(
                    Kind::InvalidParams,
                    "the address names another project",
                ));
            }
            let profile = profile_in(workspace, profile)?;
            let served = served(workspace, holder, profile)?;
            let mut matching = served
                .iter()
                .filter(|(_, deliverable)| deliverable.variable == *key);
            match (matching.next(), matching.next()) {
                (Some((name, deliverable)), None) => entry(name, deliverable),
                (Some(_), Some(_)) => Err(ProtocolError::new(
                    Kind::Conflict,
                    "two entries are delivered as this key",
                )),
                (None, _) => {
                    if declared_for_anyone(workspace, profile, |_, variable| variable == key)? {
                        Err(NOT_HELD)
                    } else {
                        Ok(Resolved::Missing)
                    }
                }
            }
        }
        Address::Native { item } => {
            let profile = session_profile
                .filter(|profile| profile_in(workspace, profile).is_ok())
                .unwrap_or(DEFAULT_PROFILE);
            let served = served(workspace, holder, profile)?;
            match served.get(item) {
                Some(deliverable) => entry(item, deliverable),
                None if declared_for_anyone(workspace, profile, |name, _| name == item)? => {
                    Err(NOT_HELD)
                }
                None => Ok(Resolved::Missing),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uri_names_a_holder_or_the_default() {
        assert_eq!(holder("safix://").unwrap(), None);
        assert_eq!(holder("safix://alice").unwrap(), Some("alice".into()));
        for refused in [
            "safix://alice?x=1",
            "safix://alice/path",
            "safix://alice#f",
            "safix://bob@alice",
            "safix://alice:22",
            "safix://al%69ce",
            "safix://..",
            "sops://alice",
            "safix:alice",
        ] {
            assert!(holder(refused).is_err(), "{refused} was accepted");
        }
    }
}
