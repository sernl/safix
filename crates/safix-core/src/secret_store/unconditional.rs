//! A change to a store whose client offers no condition on a write.
//!
//! Some stores' clients take a value and replace what is there, whatever it is
//! by then. For those the most safix can do is look twice: compare what the
//! store holds immediately before the write with what this run's own read
//! observed, refuse where they differ, and read the value back afterwards.
//! That narrows the window in which another writer's change is lost to the
//! time between the second look and the write; it does not close it, and each
//! store's guide says so.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::{Held, StoreTarget};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// What this run saw at each name.
pub(super) struct Seen {
    kind: StoreTarget,
    values: RefCell<BTreeMap<String, Option<Secret>>>,
}

impl Seen {
    pub(super) fn new(kind: StoreTarget) -> Self {
        Self {
            kind,
            values: RefCell::new(BTreeMap::new()),
        }
    }

    /// Record what a read found, for the comparison before a write.
    pub(super) fn note(&self, name: &str, found: Option<&Secret>) {
        self.values
            .borrow_mut()
            .insert(name.to_owned(), found.map(Secret::duplicate));
    }

    /// Write `value` at `name`: look again, send, and read back.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreMoved`] where the second look differs from this
    /// run's read, before anything is sent;
    /// [`Error::SecretStoreWriteUnverified`] where the store does not hold the
    /// value afterwards; and whatever `look` or `send` refuse with.
    pub(super) fn replace(
        &self,
        name: &str,
        value: &Secret,
        look: impl Fn() -> Result<Option<Held>>,
        send: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let now = look()?.and_then(|held| held.value);
        let moved = self
            .values
            .borrow()
            .get(name)
            .is_some_and(|seen| !same(seen.as_ref(), now.as_ref()));
        if moved {
            return Err(Error::SecretStoreMoved {
                target: self.kind.word(),
                address: name.to_owned(),
            });
        }
        send()?;
        let after = look()?.and_then(|held| held.value);
        if !same(after.as_ref(), Some(value)) {
            return Err(Error::SecretStoreWriteUnverified {
                target: self.kind.word(),
                address: name.to_owned(),
            });
        }
        self.note(name, Some(value));
        Ok(())
    }
}

fn same(one: Option<&Secret>, other: Option<&Secret>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => one.equals(other),
        (None, None) => true,
        _ => false,
    }
}

/// Refuse a name the client or its API would split into more than one.
///
/// Both characters end a name on the way: `=` separates a name from a value in
/// the clients' own arguments and files, and `,` separates two names in a
/// request. Evaluation refuses such a name first; this holds a projection
/// evaluation did not judge.
pub(super) fn one_name(kind: StoreTarget, name: &str) -> Result<()> {
    let matched = name.split(['=', ',']).count();
    if matched == 1 {
        return Ok(());
    }
    Err(Error::SecretStoreAddressAmbiguous {
        target: kind.word(),
        address: name.to_owned(),
        matched,
    })
}

/// A setting the store cannot be reached without.
pub(super) fn required(
    kind: StoreTarget,
    setting: &str,
    declared: Option<&String>,
) -> Result<String> {
    declared
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| Error::StoreDeclarationUnreadable {
            option: kind.option(),
            mapping: None,
            cause: format!("the target's settings name no {setting}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    fn held(text: &str) -> Held {
        Held {
            value: Some(value(text)),
        }
    }

    #[test]
    fn a_value_that_moved_is_never_sent_over() {
        let seen = Seen::new(StoreTarget::Doppler);
        seen.note("A", Some(&value("read")));
        let sent = Cell::new(false);
        let refused = seen.replace(
            "A",
            &value("ours"),
            || Ok(Some(held("theirs"))),
            || {
                sent.set(true);
                Ok(())
            },
        );
        assert!(matches!(refused, Err(Error::SecretStoreMoved { .. })));
        assert!(!sent.get());
    }

    #[test]
    fn a_value_the_store_changed_is_reported() {
        let seen = Seen::new(StoreTarget::Doppler);
        let looks = Cell::new(0);
        let refused = seen.replace(
            "A",
            &value("ours "),
            || {
                looks.set(looks.get() + 1);
                Ok((looks.get() > 1).then(|| held("ours")))
            },
            || Ok(()),
        );
        assert!(matches!(
            refused,
            Err(Error::SecretStoreWriteUnverified { .. })
        ));
    }

    #[test]
    fn a_name_that_reads_as_two_is_ambiguous() {
        assert!(one_name(StoreTarget::Doppler, "DB_PASSWORD").is_ok());
        assert!(matches!(
            one_name(StoreTarget::Doppler, "A,B"),
            Err(Error::SecretStoreAddressAmbiguous { matched: 2, .. })
        ));
        assert!(one_name(StoreTarget::Infisical, "A=B").is_err());
    }
}
