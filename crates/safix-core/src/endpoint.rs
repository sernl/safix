//! What a far side of a mapping is asked, and the one decision every target
//! reaches.
//!
//! A far side is an adapter: [`Endpoint`] is the whole of what
//! [`crate::converge`] asks a store, and a new store is one implementation of
//! it plus a declaration module. It is asked its own word, what it can carry,
//! to read one address as a value and the metadata declared beside it, where it
//! remembers a two-way agreement, to write a value, its fields and that memory
//! together, to enumerate what it holds, and its own words for the refusals
//! only a store can raise. How a store is unlocked is not a question here: a
//! store is opened by its own constructor, before the first mapping is read,
//! because what opening needs (a prompt, a session, a refresh) differs per
//! store and none of it may happen once a mapping has been judged.
//!
//! Every refusal only one far side can raise stays outside the trait, is raised
//! by that far side alone, and is named here so a later target does not inherit
//! a rule that was never about it:
//!
//! - clan's stale-generator refusal, [`Error::GeneratorDefinitionDrifted`],
//!   raised on both clan write paths — `crate::bridge::write_to_clan` through
//!   `Addressing::generator_stale`, and again on `bridge_sync`'s own push arm.
//! - clan's shared-placement address discovery, `crate::bridge::Addressing`,
//!   which asks clan which machine answers for a shared var rather than taking
//!   one from the declaration.
//! - clan's committing in its own store repository rather than in this one —
//!   the flake, or `CLAN_AGE_STORE_DIR` when the clan sets
//!   `vars.settings.age.externalStore`, where clan commits nothing if that
//!   directory is not a git repository — which is why a transfer toward clan
//!   commits nothing here.
//! - clan's ungenerated var as an ordinary absence,
//!   `crate::bridge::Outcome::AbsentAtSource`, rather than a refusal.
//! - the keepassxc value channel's single-line limit,
//!   [`Error::ValueSpansLines`], raised by `crate::store::Database::write` off
//!   this module's own [`Capabilities::multiline`].
//! - the keepassxc write burst, `crate::store::Database`'s one-write-per-entry
//!   discipline, which decides nothing about what a far side is and everything
//!   about how this one is driven.
//!
//! This module exists to delete two copies of one decision — `sync`'s `two_way`
//! and `bridge_sync`'s `judge` were the same four-way match over two different
//! far sides — rather than to anticipate a target. [`judge`] is written once
//! here and read by both callers in the same change.

use crate::bridge;
use crate::error::{Error, Result};
use crate::model::{FieldValue, Fields};
use crate::secret::Secret;
use crate::workspace::Workspace;

/// How a target carries one field's value to its own store.
///
/// The distinction is not a preference: a value that travels an argument vector
/// is readable by every process on the host, so it may carry a literal out of a
/// declaration — already world-readable in the nix store — and never a value
/// read out of an encrypted entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// In the store command's argument vector.
    Argv,
    /// On standard input or a pipe.
    Stdin,
    /// Not at all: this target's own command has no way to write the field.
    Unsupported,
}

/// One of the four fields a mapping's far side may declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldName {
    /// The username to set on the entry.
    Username,
    /// The address the credential is used at.
    Url,
    /// The entry's note.
    Notes,
    /// The entry's tags.
    Tags,
}

impl FieldName {
    /// Every field, in the order `modules/flake/safix/fields.nix`'s
    /// `fieldNames` carries them.
    ///
    /// Fixed rather than incidental: it is the order a diff reports drift in
    /// and the order a fields read asks its attributes in, so two runs over one
    /// mapping read the same.
    pub const ALL: [Self; 4] = [Self::Username, Self::Url, Self::Notes, Self::Tags];

    /// The field as the declaration spells it, and as every report names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Url => "url",
            Self::Notes => "notes",
            Self::Tags => "tags",
        }
    }
}

/// What one target can carry, per field, and what shape of value it accepts.
///
/// `multiline` is where a value-shape refusal comes from: [`Error::ValueSpansLines`]
/// is a declared property of a transport whose value channel reads one line,
/// rather than a special case in one writer. A target whose channel takes a
/// whole stream declares `multiline: true` and inherits no refusal it was never
/// subject to.
///
/// Not `Copy`: it is read through a reference by the two rules that consult it,
/// and a table is a thing a caller holds rather than a scalar it passes around.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// How this target carries a username.
    pub username: Channel,
    /// How this target carries a url.
    pub url: Channel,
    /// How this target carries a note.
    pub notes: Channel,
    /// How this target carries tags.
    pub tags: Channel,
    /// Whether this target's value channel accepts more than one line.
    pub multiline: bool,
}

impl Capabilities {
    /// The channel this target carries one field on.
    #[must_use]
    pub const fn channel(&self, field: FieldName) -> Channel {
        match field {
            FieldName::Username => self.username,
            FieldName::Url => self.url,
            FieldName::Notes => self.notes,
            FieldName::Tags => self.tags,
        }
    }
}

/// One field's value, resolved, with its provenance still in the type.
///
/// A [`Field::Literal`] holds a `String`, so an argument vector can carry it. A
/// [`Field::Resolved`] holds a [`Secret`], which has no egress that yields
/// bytes, so nothing can put it in one. The channel rule is enforced by the
/// type rather than by a branch a later edit can forget, and
/// [`Error::FieldSourceInArgv`] is what turns the resulting impossibility into
/// a sentence before a run reaches it.
pub enum Field {
    /// A value written in the declaration, and therefore not a secret.
    Literal(String),
    /// A value read out of another entry the same person holds.
    Resolved(Secret),
}

impl Field {
    /// Whether two fields hold the same value.
    ///
    /// A literal is compared by materialising it through [`Secret::read_from`],
    /// never by taking bytes out of a resolved value: the direction is one-way
    /// by construction, which is the whole reason the two shapes are distinct
    /// types rather than one string and a flag.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Literal(ours), Self::Literal(theirs)) => ours == theirs,
            (Self::Resolved(ours), Self::Resolved(theirs)) => ours.equals(theirs),
            (Self::Literal(text), Self::Resolved(secret))
            | (Self::Resolved(secret), Self::Literal(text)) => {
                Secret::read_from(&mut text.as_bytes())
                    .is_ok_and(|materialised| materialised.equals(secret))
            }
        }
    }
}

/// The fields of one mapping, resolved: what the declaration says, or what the
/// far side was found holding.
#[derive(Default)]
pub struct ResolvedFields {
    /// The username, or none where the declaration names no username.
    pub username: Option<Field>,
    /// The url, or none.
    pub url: Option<Field>,
    /// The note, or none.
    pub notes: Option<Field>,
    /// The tags, empty where the declaration names none.
    pub tags: Vec<Field>,
}

impl ResolvedFields {
    /// Whether anything at all is declared here.
    ///
    /// What decides whether a fields read happens at all: a mapping declaring
    /// no field issues exactly the argument vectors it issued before fields
    /// existed.
    #[must_use]
    pub fn declares(&self) -> bool {
        self.username.is_some()
            || self.url.is_some()
            || self.notes.is_some()
            || !self.tags.is_empty()
    }

    /// The fields a read has to ask for, in [`FieldName::ALL`] order.
    #[must_use]
    pub fn wanted(&self) -> Vec<FieldName> {
        let mut wanted = Vec::new();
        if self.username.is_some() {
            wanted.push(FieldName::Username);
        }
        if self.url.is_some() {
            wanted.push(FieldName::Url);
        }
        if self.notes.is_some() {
            wanted.push(FieldName::Notes);
        }
        if !self.tags.is_empty() {
            wanted.push(FieldName::Tags);
        }
        wanted
    }

    /// The declared fields the held side does not match, in [`FieldName::ALL`]
    /// order.
    ///
    /// A field the declaration does not name is never compared and never
    /// reported, whatever the far side holds there: safix declares nothing
    /// about it, and an entry's own username is the operator's until a
    /// declaration claims it.
    ///
    /// `tags` compares as an ordered list, and a length difference is a
    /// difference — the far side stores them in an order, so a declaration that
    /// names a different order names a different state.
    #[must_use]
    pub fn diff(&self, held: &Self) -> Vec<&'static str> {
        let mut drifted = Vec::new();
        for field in FieldName::ALL {
            let differs = match field {
                FieldName::Username => differs(self.username.as_ref(), held.username.as_ref()),
                FieldName::Url => differs(self.url.as_ref(), held.url.as_ref()),
                FieldName::Notes => differs(self.notes.as_ref(), held.notes.as_ref()),
                FieldName::Tags => {
                    !self.tags.is_empty()
                        && (self.tags.len() != held.tags.len()
                            || self
                                .tags
                                .iter()
                                .zip(held.tags.iter())
                                .any(|(ours, theirs)| !ours.equals(theirs)))
                }
            };
            if differs {
                drifted.push(field.as_str());
            }
        }
        drifted
    }
}

/// Whether one declared scalar field differs from what the far side holds.
///
/// An undeclared field never differs, which is [`ResolvedFields::diff`]'s
/// stated semantics rather than a shortcut.
fn differs(ours: Option<&Field>, theirs: Option<&Field>) -> bool {
    ours.is_some_and(|ours| !theirs.is_some_and(|theirs| ours.equals(theirs)))
}

/// What one address on a far side holds: a value, and the fields beside it.
pub struct Record {
    /// The value, or none where the far side holds no entry there.
    pub value: Option<Secret>,
    /// The fields the far side carries beside it.
    pub fields: ResolvedFields,
}

/// Whether the far side already holds an entry at the address being written.
///
/// Passed to a write rather than recomputed by it: the caller already read the
/// address to decide there was anything to do, and a second question would be a
/// second answer the two could disagree over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Nothing there yet; the write creates the entry.
    Absent,
    /// An entry is there; the write edits it.
    Present,
}

/// What a two-way convergence decided, in words no target owns.
///
/// Each target maps this onto its own report words, because the targets do not
/// report the same set of outcomes — `crate::bridge::bridge_sync::Outcome` has
/// no unjudged variant at all, and `crate::sync::Outcome` has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to do.
    Unchanged,
    /// Both sides moved, or neither matches an agreement this run can account
    /// for. Nothing is written.
    Conflict,
    /// The far side is written from safix's, remembering the agreement where
    /// the mode records one.
    PushValue {
        /// Whether the new agreement is recorded.
        remember: bool,
    },
    /// safix's side is written from the far side, on the same terms.
    PullValue {
        /// Whether the new agreement is recorded.
        remember: bool,
    },
}

/// The three-way decision, against the agreement a companion entry remembers.
///
/// A memory that is absent takes bootstrap semantics: write where one side is
/// empty, report everything else. Never a guess — the one thing that cannot happen here is
/// picking a winner from a clock.
///
/// The memory is whatever the caller remembers with, and `agrees` is how it
/// checks a value against one: a store target reads a `crate::agreement` record,
/// and the clan bridge a line under its own tag, so that neither mechanism can
/// read the other's memory.
#[must_use]
pub fn judge<M>(
    ours: Option<&Secret>,
    theirs: Option<&Secret>,
    remembered: Option<&M>,
    agrees: &dyn Fn(&M, &Secret) -> bool,
) -> Verdict {
    match (ours, theirs) {
        (None, None) => Verdict::Unchanged,
        (Some(_), None) => Verdict::PushValue { remember: true },
        (None, Some(_)) => Verdict::PullValue { remember: true },
        (Some(ours), Some(theirs)) => {
            if ours.equals(theirs) {
                return Verdict::Unchanged;
            }
            let Some(remembered) = remembered else {
                return Verdict::Conflict;
            };
            match (agrees(remembered, ours), agrees(remembered, theirs)) {
                // safix is where the agreement left it, so the far side is the
                // side that moved.
                (true, false) => Verdict::PullValue { remember: true },
                (false, true) => Verdict::PushValue { remember: true },
                // Both moved, or neither matches an agreement this run cannot
                // account for. Either way nothing is written.
                _ => Verdict::Conflict,
            }
        }
    }
}

/// What one read of a far side found: the record, and the agreement the far
/// side remembers when it carries that memory on the item itself.
pub struct Reading {
    /// The value and the fields at the address.
    pub record: Record,
    /// The memory, when it rides on the item and arrived with this read; none
    /// where this store keeps it apart, which [`Endpoint::recall`] answers.
    pub memory: Option<Secret>,
}

/// One of several writes a store is asked to make as one, as
/// [`Endpoint::write`] takes them.
pub struct Write<'a> {
    /// Where the value goes.
    pub address: &'a str,
    /// The value and the declared fields.
    pub record: &'a Record,
    /// Whether this run found an entry there.
    pub existing: Existing,
    /// The memory of the agreement, where the mode records one.
    pub memory: Option<&'a Secret>,
}

/// For clients without conditional writes, compare another reading just before dispatch.
pub(crate) fn unchanged(
    endpoint: &dyn Endpoint,
    address: &str,
    existing: Existing,
    value: Option<&Secret>,
    fields: &ResolvedFields,
) -> Result<()> {
    let same = match (existing, endpoint.read(address, fields)?) {
        (Existing::Absent, None) => true,
        (Existing::Present, Some(now)) => {
            let equal = match (value, now.record.value) {
                (Some(before), Some(after)) => before.equals(&after),
                (None, None) => true,
                _ => false,
            };
            equal
                && fields.diff(&now.record.fields).is_empty()
                && now.record.fields.diff(fields).is_empty()
        }
        _ => false,
    };
    if same {
        Ok(())
    } else {
        Err(Error::StoreMoved {
            target: endpoint.target(),
            address: address.to_owned(),
            reason: String::from("the item changed after safix read it"),
        })
    }
}

/// The far side of a mapping, as the questions a convergence asks it.
///
/// Every value and every field read from another entry crosses to the store on
/// standard input, a pipe, or a channel its tool documents as readable by the
/// same account alone, and never in an argument vector; [`Capabilities`] is
/// where a store says which of its fields could only travel one.
pub trait Endpoint {
    /// The word the command line, the modes and the refusals name this store
    /// by.
    fn target(&self) -> &'static str;

    /// What this far side can carry, per field.
    fn capabilities(&self) -> Capabilities;

    /// What the far side holds at one address, or nothing where it holds no
    /// entry there. An entry that exists without a value is a reading whose
    /// record has no value, which is how a pulling mode tells an empty item
    /// from an absent one.
    ///
    /// `declared` is what decides which attributes are asked for and whether a
    /// second invocation happens at all.
    ///
    /// # Errors
    ///
    /// The far side's own refusal over that address, including an address that
    /// names more than one item.
    fn read(&self, address: &str, declared: &ResolvedFields) -> Result<Option<Reading>>;

    /// Recheck a non-versioned item immediately before replacing it.
    /// Versioned stores check the revision as part of the write instead.
    ///
    /// # Errors
    /// The item moved or the new reading failed.
    fn recheck(
        &self,
        _address: &str,
        _existing: Existing,
        _value: Option<&Secret>,
        _fields: &ResolvedFields,
    ) -> Result<()> {
        Ok(())
    }

    /// Check a proposed replacement without writing it, for both plans and writes.
    ///
    /// # Errors
    ///
    /// The target cannot safely store this record at the selected address.
    fn check_write(&self, _address: &str, _record: &Record) -> Result<()> {
        Ok(())
    }

    /// Check the store-side agreement write before pulling from this address.
    ///
    /// # Errors
    ///
    /// The agreement cannot safely be added to this item.
    fn check_remember(&self, _address: &str) -> Result<()> {
        Ok(())
    }

    /// The agreement remembered for one address, when the store keeps it apart
    /// from the item. Every two-way mapping checks the format, including a
    /// bootstrap that would otherwise overwrite the previous agreement.
    fn recall(&self, _address: &str) -> Option<Secret> {
        None
    }

    /// Write a value, the declared fields beside it and, when given, the
    /// memory: in one write where the store allows, otherwise the memory after
    /// the value and never before it.
    ///
    /// # Errors
    ///
    /// The far side's own refusal over that address, including a value its own
    /// channel cannot carry whole.
    fn write(
        &mut self,
        address: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()>;

    /// What the pushes of a run have to share for this store to take them in one
    /// write, for a store whose every write disturbs what uses it; none where
    /// each push is a write of its own.
    fn together<'a>(&self, _address: &'a str) -> Option<&'a str> {
        None
    }

    /// Make the writes that share an answer of [`Endpoint::together`], and say of
    /// each, in their order, what [`Endpoint::write`] would have said of it.
    fn write_together(&mut self, writes: &[Write<'_>]) -> Vec<Result<()>> {
        writes
            .iter()
            .map(|write| self.write(write.address, write.record, write.existing, write.memory))
            .collect()
    }

    /// Record the memory after a pull, against what the store already holds.
    ///
    /// # Errors
    ///
    /// The far side's own refusal over that address.
    fn remember(&mut self, address: &str, memory: &Secret, declared: ResolvedFields) -> Result<()>;

    /// The file or directory one address is read from, for a store that
    /// encrypts to public keys on this machine. Whoever can write there can
    /// replace a value without holding a key.
    fn unauthenticated(&self, _address: &str) -> Option<&std::path::Path> {
        None
    }

    /// Every address the far side holds under the declared namespace.
    ///
    /// # Errors
    ///
    /// The far side's own refusal to enumerate.
    fn list(&self) -> Result<Vec<String>>;

    /// Every address [`Endpoint::list`] may name that one mapping accounts
    /// for: its own address, and a companion where the memory is kept apart.
    fn claims(&self, address: &str) -> Vec<String> {
        vec![address.to_owned()]
    }

    /// This store's refusal for a pulling mapping whose address holds nothing
    /// to pull: no entry at all, or, where `existing` is present, an entry
    /// without a value.
    fn absent(&self, mapping: &str, address: &str, mode: &'static str, existing: Existing)
    -> Error;

    /// Why an entry read without a value cannot be compared, for a store that
    /// never returns one; none where a missing value means an empty entry.
    fn withheld(&self, _address: &str) -> Option<Error> {
        None
    }

    /// Whether the read that just returned `found` can be taken at its word by
    /// a delivery, which asks the next store on an answer of "no such item".
    ///
    /// Called after [`Endpoint::read`] and only by a delivery, for a store
    /// whose read reports as absent what it could not look at, or answers with
    /// one of several items: a mapping's convergence reports either as its own
    /// outcome, and a delivery has nobody to report it to.
    ///
    /// # Errors
    ///
    /// The store's refusal over that address, saying what the read passed
    /// over.
    fn vouch(&self, _address: &str, _found: bool) -> Result<()> {
        Ok(())
    }

    /// Confirm this run's writes together, once every one of them was made, for
    /// a store that can only be asked about them afterwards; the addresses
    /// whose write does not stand, each with why.
    fn unconfirmed(&mut self) -> Vec<(String, Error)> {
        Vec::new()
    }

    /// Whether a read error refuses the mapping, because the operator has to
    /// change something, rather than leaving it unjudged.
    fn refuses(&self, _error: &Error) -> bool {
        false
    }

    /// This store's refusal for a pull safix's own write path did not land,
    /// carrying what that path said.
    fn failed(&self, address: &str, output: String) -> Error;
}

/// Resolve a mapping's declared fields against what the target can carry.
///
/// Three refusals and one read, in that order per field: a field whose channel
/// is [`Channel::Unsupported`] is refused with [`Error::FieldUnsupported`]; an
/// `{ entry = … }` source on a [`Channel::Argv`] field is refused with
/// [`Error::FieldSourceInArgv`], because the resolved value is a secret and an
/// argument vector is not a channel one may travel; a literal becomes a
/// [`Field::Literal`] whatever the channel, because a declaration is evaluated
/// into a world-readable store and is therefore not a secret; and an
/// `{ entry = … }` source on a [`Channel::Stdin`] field is read through the
/// same reader safix's own side of every mapping is read through and becomes a
/// [`Field::Resolved`].
///
/// The `Stdin` arm has no production caller in this change: keepassxc declares
/// no `Stdin` field, so every field it can carry is refused or literal. Its
/// first caller is `add-pass-bridge`, and it is complete and unit-tested here
/// against a fixture whose four channels are all `Stdin`, because shipping the
/// refusal without the resolution would make the refusal a statement about
/// nothing.
///
/// # Errors
///
/// [`Error::FieldUnsupported`] or [`Error::FieldSourceInArgv`] for the two
/// capability refusals; [`Error::UnknownName`] where the named entry is not one
/// that person holds, and [`Error::NoValueYet`] where they hold it and no value
/// has been written into it; and whatever reading that entry refuses with.
pub fn resolve_fields(
    workspace: &Workspace,
    target: &'static str,
    user: &str,
    declared: &Fields,
    capabilities: &Capabilities,
) -> Result<ResolvedFields> {
    let scalar = |field: FieldName, value: Option<&FieldValue>| match value {
        None => Ok(None),
        Some(value) => resolve_one(workspace, target, user, field, value, capabilities).map(Some),
    };

    Ok(ResolvedFields {
        username: scalar(FieldName::Username, declared.username.as_ref())?,
        url: scalar(FieldName::Url, declared.url.as_ref())?,
        notes: scalar(FieldName::Notes, declared.notes.as_ref())?,
        tags: declared
            .tags
            .iter()
            .map(|value| {
                resolve_one(
                    workspace,
                    target,
                    user,
                    FieldName::Tags,
                    value,
                    capabilities,
                )
            })
            .collect::<Result<Vec<_>>>()?,
    })
}

/// One declared field, resolved or refused.
fn resolve_one(
    workspace: &Workspace,
    target: &'static str,
    user: &str,
    field: FieldName,
    value: &FieldValue,
    capabilities: &Capabilities,
) -> Result<Field> {
    match (capabilities.channel(field), value) {
        (Channel::Unsupported, _) => Err(Error::FieldUnsupported {
            target,
            field: field.as_str(),
        }),
        (Channel::Argv, FieldValue::Entry { entry }) => Err(Error::FieldSourceInArgv {
            target,
            field: field.as_str(),
            entry: entry.clone(),
        }),
        (Channel::Argv | Channel::Stdin, FieldValue::Literal(text)) => {
            Ok(Field::Literal(text.clone()))
        }
        (Channel::Stdin, FieldValue::Entry { entry }) => {
            // An entry the person does not hold is refused by name by the
            // resolver this read goes through. An entry they hold that has
            // never been written is the other absence, and its remedy is to
            // write it rather than to rename it.
            let held = bridge::held_by_safix(workspace, target, user, entry)?;
            match held {
                Some(value) => Ok(Field::Resolved(value)),
                None => Err(Workspace::no_value_yet(
                    user,
                    entry,
                    workspace.resolve(user, entry)?,
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::Git;
    use crate::nix::Nix;
    use crate::sops::Sops;

    fn secret(bytes: &str) -> Secret {
        Secret::read_from(&mut bytes.as_bytes()).unwrap()
    }

    /// A workspace over a directory that is not a flake.
    ///
    /// Every refusal asserted below is reached before the workspace is touched
    /// at all, which is itself part of the claim: a declaration the target
    /// cannot carry is refused without a repository, a key or a database in
    /// reach.
    fn unreachable_workspace() -> Workspace {
        Workspace::at(
            std::path::PathBuf::from("/nonexistent/safix-endpoint-fixture"),
            std::path::PathBuf::from("/nonexistent/safix-endpoint-fixture"),
            Git::default(),
            Nix::from_environment(),
            Sops::from_environment(),
        )
    }

    /// Every channel a pipe, so the `Stdin` arm is reachable and neither
    /// refusal is.
    fn all_stdin() -> Capabilities {
        Capabilities {
            username: Channel::Stdin,
            url: Channel::Stdin,
            notes: Channel::Stdin,
            tags: Channel::Stdin,
            multiline: true,
        }
    }

    /// keepassxc's own table, as `modules/flake/safix/fields.nix` declares it.
    fn keepassxc() -> Capabilities {
        Capabilities {
            username: Channel::Argv,
            url: Channel::Argv,
            notes: Channel::Argv,
            tags: Channel::Unsupported,
            multiline: false,
        }
    }

    fn declared(json: &str) -> Fields {
        serde_json::from_str(json).unwrap()
    }

    fn resolve(capabilities: &Capabilities, fields: &Fields) -> Result<ResolvedFields> {
        resolve_fields(
            &unreachable_workspace(),
            "keepassxc",
            "alice",
            fields,
            capabilities,
        )
    }

    /// The two targets' own `agrees` both compare a remembered line against the
    /// one a converging write would record. This is that shape with the format
    /// tag removed, which is the part each target keeps to itself.
    fn agrees(remembered: &Secret, value: &Secret) -> bool {
        remembered.equals(value)
    }

    #[test]
    fn judge_is_the_decision_sync_and_the_bridge_both_reached() {
        let ours = secret("ours");
        let theirs = secret("theirs");
        let same = secret("ours");

        assert_eq!(judge(None, None, None, &agrees), Verdict::Unchanged);
        assert_eq!(
            judge(Some(&ours), None, None, &agrees),
            Verdict::PushValue { remember: true }
        );
        assert_eq!(
            judge(None, Some(&theirs), None, &agrees),
            Verdict::PullValue { remember: true }
        );
        assert_eq!(
            judge(Some(&ours), Some(&same), None, &agrees),
            Verdict::Unchanged
        );
        // Two differing values and no memory is a conflict rather than a guess.
        assert_eq!(
            judge(Some(&ours), Some(&theirs), None, &agrees),
            Verdict::Conflict
        );
        // safix is where the agreement left it, so the far side moved.
        assert_eq!(
            judge(Some(&ours), Some(&theirs), Some(&secret("ours")), &agrees),
            Verdict::PullValue { remember: true }
        );
        assert_eq!(
            judge(Some(&ours), Some(&theirs), Some(&secret("theirs")), &agrees),
            Verdict::PushValue { remember: true }
        );
        // A memory matching neither side is one this run cannot account for,
        // and both sides having moved is the same answer.
        assert_eq!(
            judge(Some(&ours), Some(&theirs), Some(&secret("older")), &agrees),
            Verdict::Conflict
        );
    }

    #[test]
    fn a_field_the_declaration_does_not_name_is_never_compared() {
        let declaration = ResolvedFields {
            username: Some(Field::Literal("alice@example.com".to_owned())),
            ..ResolvedFields::default()
        };
        let held = ResolvedFields {
            username: Some(Field::Literal("alice@example.com".to_owned())),
            url: Some(Field::Literal(
                "https://the-operator-put-this-here".to_owned(),
            )),
            notes: Some(Field::Literal("and so is this".to_owned())),
            tags: vec![Field::Literal("and-this".to_owned())],
        };

        assert_eq!(declaration.diff(&held), [] as [&str; 0]);
        assert_eq!(declaration.wanted(), vec![FieldName::Username]);
        assert!(declaration.declares());
        assert!(!ResolvedFields::default().declares());
    }

    /// The sibling of the tag-order claim: the names a diff returns come back
    /// in [`FieldName::ALL`] order rather than in whatever order the drift was
    /// found in, which is what makes a report's field order fixed.
    #[test]
    fn a_diff_names_the_drifted_fields_in_one_fixed_order() {
        let declaration = ResolvedFields {
            notes: Some(Field::Literal("minted by safix".to_owned())),
            url: Some(Field::Literal("https://grafana.example.com".to_owned())),
            username: Some(Field::Literal("alice@example.com".to_owned())),
            tags: vec![Field::Literal("work".to_owned())],
        };

        assert_eq!(
            declaration.diff(&ResolvedFields::default()),
            vec!["username", "url", "notes", "tags"]
        );
        assert_eq!(
            declaration.wanted(),
            vec![
                FieldName::Username,
                FieldName::Url,
                FieldName::Notes,
                FieldName::Tags
            ]
        );
    }

    #[test]
    fn an_ordered_tag_list_differs_by_order() {
        let declaration = ResolvedFields {
            tags: vec![
                Field::Literal("work".to_owned()),
                Field::Literal("fleet".to_owned()),
            ],
            ..ResolvedFields::default()
        };
        let reordered = ResolvedFields {
            tags: vec![
                Field::Literal("fleet".to_owned()),
                Field::Literal("work".to_owned()),
            ],
            ..ResolvedFields::default()
        };
        let shorter = ResolvedFields {
            tags: vec![Field::Literal("work".to_owned())],
            ..ResolvedFields::default()
        };

        assert_eq!(declaration.diff(&reordered), vec!["tags"]);
        assert_eq!(declaration.diff(&shorter), vec!["tags"]);
        assert_eq!(declaration.diff(&declaration), [] as [&str; 0]);
    }

    #[test]
    fn a_literal_and_a_read_value_compare_without_leaving_the_secret_type() {
        let literal = Field::Literal("alice@example.com".to_owned());
        let read = Field::Resolved(secret("alice@example.com"));
        let other = Field::Resolved(secret("bob@example.com"));

        assert!(literal.equals(&read));
        assert!(read.equals(&literal));
        assert!(!literal.equals(&other));
        assert!(read.equals(&read));

        // And the comparison survives the round trip a held field takes: a
        // declared literal against the same bytes read back off the far side.
        let declaration = ResolvedFields {
            notes: Some(Field::Literal("minted by safix".to_owned())),
            ..ResolvedFields::default()
        };
        let held = ResolvedFields {
            notes: Some(Field::Resolved(secret("minted by safix"))),
            ..ResolvedFields::default()
        };
        assert_eq!(declaration.diff(&held), [] as [&str; 0]);
    }

    #[test]
    fn an_unsupported_field_is_refused_naming_the_target_and_the_field() {
        let refusal = resolve(&keepassxc(), &declared(r#"{"tags": ["work"]}"#));
        assert!(matches!(
            refusal,
            Err(Error::FieldUnsupported {
                target: "keepassxc",
                field: "tags"
            })
        ));

        // The same declaration against a table that carries tags on a pipe is
        // not refused for being tags, which is what makes the refusal the
        // table's rather than the field name's.
        let accepted = resolve(&all_stdin(), &declared(r#"{"tags": ["work"]}"#));
        assert!(!matches!(accepted, Err(Error::FieldUnsupported { .. })));
    }

    #[test]
    fn an_entry_source_on_an_argv_channel_is_refused() {
        let refusal = resolve(
            &keepassxc(),
            &declared(r#"{"notes": {"entry": "grafana-note"}}"#),
        );
        let Err(Error::FieldSourceInArgv {
            target,
            field,
            entry,
        }) = refusal
        else {
            unreachable!("an entry source on an argv channel was not refused")
        };
        assert_eq!(target, "keepassxc");
        assert_eq!(field, "notes");
        assert_eq!(entry, "grafana-note");

        // A literal on the same field and the same channel is admissible, and
        // resolves without a repository in reach: the declaration it came from
        // is already world-readable.
        let Ok(resolved) = resolve(&keepassxc(), &declared(r#"{"notes": "minted by safix"}"#))
        else {
            unreachable!("a literal on an argv channel was refused")
        };
        assert!(matches!(resolved.notes, Some(Field::Literal(_))));
        assert_eq!(resolved.wanted(), vec![FieldName::Notes]);
    }

    #[test]
    fn an_entry_source_on_a_stdin_channel_resolves() {
        // On an all-pipes table an entry source is a read rather than a
        // refusal. The read cannot succeed here — the workspace names no flake
        // — and what is asserted is exactly that: the arm reaches the reader
        // rather than either capability refusal, which is the whole of what the
        // `Stdin` arm's existence claims until `add-pass-bridge` gives it a
        // production caller.
        let refusal = resolve(
            &all_stdin(),
            &declared(r#"{"username": {"entry": "grafana-user"}}"#),
        );
        let Err(reason) = refusal else {
            unreachable!("a read against a workspace naming no flake succeeded")
        };
        assert!(!matches!(
            reason,
            Error::FieldUnsupported { .. } | Error::FieldSourceInArgv { .. }
        ));

        // And a literal on the same all-pipes table resolves, so the arm above
        // is the entry source's alone.
        let Ok(resolved) = resolve(&all_stdin(), &declared(r#"{"username": "alice"}"#)) else {
            unreachable!("a literal on a stdin channel was refused")
        };
        assert!(matches!(resolved.username, Some(Field::Literal(_))));
    }
}
