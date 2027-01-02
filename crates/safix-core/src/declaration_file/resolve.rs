//! The registry resolved into the projection: placements, audiences, governed
//! files, recipients, rotation and the generator plan, computed by the rules of
//! `modules/flake/safix/resolve.nix` for a declaration file.
//!
//! The reference stays the nix resolver. Every function here names the
//! function of `resolve.nix` it follows, and the agreement check compares the
//! two over every fixture, so a rule ported wrongly is a red check rather
//! than a quiet difference.
//!
//! # The reference rules a declaration file can reach
//!
//! The refused fixtures cover the reference rules for entries, subjects,
//! grants and storage. Each
//! reachable rule names the refused fixture under
//! `modules/flake/checks/declaration-file/fixtures/refused/` that holds it.
//!
//! Ported here, because the registry can reach them:
//!
//! - `entryErrors` (`:1792-1813`): `declaration_invalid-format`,
//!   `declaration_invalid-age-with-sops-key`.
//! - `undefinedRotationPolicy` (`:1842-1846`):
//!   `declaration_invalid-undefined-rotation`.
//! - `recipientErrors` (`:1847-1863`): `declaration_invalid-unsafe-recipient`,
//!   `declaration_invalid-lowercase-pgp`.
//! - `formatAudienceErrors` (`:1864-1887`): `declaration_invalid-age-to-pgp`.
//! - `fileCollisions` (`:1888-1915`): `declaration_invalid-file-collision`.
//! - `anchorConflict` (`:2051-2068`): `declaration_invalid-anchor-conflict`.
//! - `ownerWithoutRecipient` (`:2069-2087`):
//!   `declaration_invalid-owner-without-recipient`.
//! - `keylessCarrier` (`:2088-2101`): `declaration_invalid-keyless-carrier`.
//! - `noRecipientKey` (`:2351-2356`):
//!   `declaration_invalid-grantee-without-recipient`.
//! - `storageViolations` (`:305-340`): `declaration_invalid-storage-malformed`,
//!   `declaration_invalid-storage-overlap`.
//! - `subjectNameCollision` and `unsafeSubjectName`, for a recovery key and a
//!   person: `declaration_invalid-recovery-key-called-like-a-user`,
//!   `declaration_invalid-recovery-key-name`.
//! - `emptyRecoveryNote`: `declaration_invalid-recovery-key-empty-note`.
//! - `sharedRecoveryRecipient`:
//!   `declaration_invalid-recovery-key-is-a-persons-recipient`,
//!   `declaration_invalid-recovery-key-is-a-persons-spare`,
//!   `declaration_invalid-recovery-key-is-another-recovery-key`.
//! - `recoverablePublic`: `declaration_invalid-recovery-key-on-a-public-output`.
//!
//! Reachable in the registry's shape, but refused earlier by the parser or the
//! merge, so the reference rule never sees such a registry:
//!
//! - `unsafeUserName` (`:1921-1932`): `declaration_invalid-user-name`.
//! - `unsafeAnchorName` (`:1941-1951`) and `unsafeCustodyAnchorName`
//!   (`:1952-1965`): `declaration_invalid-anchor-name`.
//! - `unsafeSecretName` (`:2016-2027`): `declaration_invalid-key-shape`,
//!   `declaration_invalid-trailing-dash`, `declaration_invalid-profile-separator`.
//! - `unknownReference` (`:2135-2154`): `declaration_invalid-undeclared-holder`,
//!   `declaration_invalid-undeclared-grantee`.
//! - `sharedAndGranted` (`:2102-2117`): `declaration_invalid-shared-with-carried`.
//! - `sharedPrivateEntry` (`:2118-2129`):
//!   `declaration_invalid-shared-without-carriers`.
//! - `carriedAndPrivate` (`:2302-2309`): `declaration_invalid-held-and-carried`.
//! - `notHeld` (`:2310-2319`): `declaration_invalid-shared-without-carriers`,
//!   since a carried entry names at least its carriers.
//! - `ownAndShared` (`:2357-2373`): `declaration_invalid-grant-to-holder`.
//! - `sharedTwice` (`:2374-2392`): `declaration_invalid-duplicate-grantee`.
//! - `unknownRecoveryKey`: `declaration_invalid-recovery-key-undeclared`,
//!   `declaration_invalid-recovery-key-names-a-user`,
//!   `declaration_invalid-recovery-key-named-twice`.
//!
//! Subject, grant and silo violations are checked together in `fleet`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::expand::{Entry, Generator, Person, Registry};
use super::names::NAME_PATTERN;
use crate::model::{OptionValue, TypedKind};
use crate::typed::options::{self, Options};
use crate::{Error, Result};

/// The audience separator of `audienceSeparator`.
const SEPARATOR: &str = ",";

/// A rotation interval in seconds, as `rotationSeconds` computes it, or `None`
/// for one that is not `[1-9][0-9]*[hdw]` or does not fit nix's integers.
pub(crate) fn interval_seconds(every: &str) -> Option<i64> {
    let unit = every.chars().last()?;
    let digits = every.get(..every.len().checked_sub(1)?)?;
    let scale: i64 = match unit {
        'h' => 3600,
        'd' => 86_400,
        'w' => 604_800,
        _ => return None,
    };
    if digits.starts_with('0') || digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok()?.checked_mul(scale)
}

/// Whether a recipient is one the policy can carry, as `validRecipient` judges.
pub(crate) fn valid_recipient(key: &str) -> bool {
    match key.strip_prefix("pgp:") {
        Some(fingerprint) => {
            (fingerprint.len() == 40 || fingerprint.len() == 64)
                && fingerprint
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
        }
        None => {
            !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/= ._:@-".contains(c))
        }
    }
}

pub(crate) fn is_pgp(key: &str) -> bool {
    key.starts_with("pgp:")
}

/// One file of the audience table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AudienceRow {
    pub(crate) file: String,
    pub(crate) audience: Vec<String>,
    pub(crate) format: String,
    pub(crate) dir: String,
    pub(crate) legacy: bool,
    pub(crate) recipients: Vec<String>,
}

/// The registry, resolved.
#[derive(Debug, Clone)]
pub(crate) struct Resolved<'r> {
    pub(crate) registry: &'r Registry,
    /// File to row, the first row for a file kept, as `listToAttrs` keeps it.
    pub(crate) audiences: BTreeMap<String, AudienceRow>,
    /// Each generator's options with every default written out, by the name
    /// of the entry it is declared on.
    options: BTreeMap<String, Options>,
}

/// The keys one person's custody consists of: recovery identities in anchor
/// order, then their recipient (`recipientsOf`).
pub(crate) fn recipients_of(person: &Person) -> Vec<String> {
    person
        .recovery
        .values()
        .map(|recovery| recovery.key.clone())
        .chain(person.recipient.clone())
        .collect()
}

fn unique(keys: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = Vec::new();
    for key in keys {
        if !seen.contains(&key) {
            seen.push(key);
        }
    }
    seen
}

/// `builtins.dirOf`: everything before the last `/`, or `.` when there is none.
pub(crate) fn dir_of(path: &str) -> String {
    path.rsplit_once('/')
        .map_or_else(|| ".".to_owned(), |(dir, _)| dir.to_owned())
}

impl Registry {
    /// `ownEntry`: the record an owner holds for one of their own names.
    pub(super) fn own_entry(&self, owner: &str, name: &str) -> Option<&Entry> {
        let person = self.users.get(owner)?;
        person.private.get(name).or_else(|| {
            person
                .carries
                .contains(name)
                .then(|| self.catalogue.get(name))
                .flatten()
        })
    }

    /// `isShared`.
    pub(super) fn is_shared(&self, owner: &str, name: &str) -> bool {
        self.catalogue.get(name).is_some_and(|entry| entry.shared)
            && self
                .users
                .get(owner)
                .is_some_and(|person| !person.private.contains_key(name))
    }

    /// `carriersOf`.
    fn carriers_of(&self, name: &str) -> Vec<String> {
        self.users
            .iter()
            .filter(|(_, person)| person.carries.contains(name))
            .map(|(user, _)| user.clone())
            .collect()
    }

    /// `audienceOf`.
    pub(super) fn audience_of(&self, owner: &str, name: &str) -> Vec<String> {
        let mut audience: BTreeSet<String> = BTreeSet::new();
        if self.is_shared(owner, name) {
            audience.extend(self.carriers_of(name));
        } else {
            audience.insert(owner.to_owned());
            if let Some(person) = self.users.get(owner) {
                for (grantee, granted) in &person.shared_with {
                    if granted.contains(name) {
                        audience.insert(self.fleet.element(grantee));
                    }
                }
            }
        }
        if let Some(entry) = self.own_entry(owner, name) {
            audience.extend(entry.recoverable_by.iter().cloned());
        }
        audience.into_iter().collect()
    }

    /// `audienceFileOf`.
    pub(super) fn audience_file(&self, audience: &[String]) -> String {
        let encrypted = &self.storage.encrypted;
        match audience {
            [one] => format!("{encrypted}/users/{one}/secrets.yaml"),
            _ => format!(
                "{encrypted}/shared/{}/secrets.yaml",
                audience.join(SEPARATOR)
            ),
        }
    }

    /// `audienceRecipients`.
    fn audience_recipients(&self, audience: &[String]) -> Vec<String> {
        unique(
            audience
                .iter()
                .flat_map(|element| self.fleet.leaves(element))
                .flat_map(|member| {
                    if let Some(person) = self.users.get(member) {
                        let mut keys = recipients_of(person);
                        keys.extend(
                            person
                                .escrowed_to
                                .iter()
                                .flat_map(|o| self.fleet.custody(o)),
                        );
                        keys
                    } else if let Some(key) = self.recovery_keys.get(member) {
                        vec![key.recipient.clone()]
                    } else if let Some(machine) = self.fleet.machines.get(member) {
                        machine.recipient.iter().cloned().collect()
                    } else {
                        self.fleet.custody(member).collect()
                    }
                }),
        )
    }

    /// `ownedNames`, over every owner, in owner then name order.
    pub(super) fn owned(&self) -> impl Iterator<Item = (&String, &String)> {
        self.users.iter().flat_map(|(owner, person)| {
            let names: BTreeSet<&String> =
                person.carries.iter().chain(person.private.keys()).collect();
            names.into_iter().map(move |name| (owner, name))
        })
    }

    /// `sourcesIn`: every name one user's placements carry, with the origin
    /// and the owner of each, a later source replacing an earlier one.
    pub(super) fn sources(&self, user: &str) -> BTreeMap<&String, (&'static str, &String)> {
        let mut sources = BTreeMap::new();
        let Some((user, person)) = self.users.get_key_value(user) else {
            return sources;
        };
        for name in &person.carries {
            sources.insert(name, ("carries", user));
        }
        for name in person.private.keys() {
            sources.insert(name, ("private", user));
        }
        for (owner, granter) in &self.users {
            for (reference, names) in &granter.shared_with {
                if owner != user && self.fleet.leaves(reference).contains(user.as_str()) {
                    for name in names {
                        sources.insert(name, ("shared", owner));
                    }
                }
            }
        }
        sources.retain(|name, (_, owner)| self.own_entry(owner, name).is_some());
        sources
    }

    /// `publiclyDeclared`: a generator among one user's placements names this
    /// one as an output with `secret = false`.
    pub(super) fn published(
        &self,
        name: &str,
        sources: &BTreeMap<&String, (&'static str, &String)>,
    ) -> bool {
        sources.iter().any(|(other, (_, holder))| {
            self.own_entry(holder, other)
                .and_then(|other| other.generator.as_ref())
                .and_then(|generator| generator.files.get(name))
                .is_some_and(|file| !file.secret)
        })
    }

    /// The generators one user's plan holds: those on entries they own.
    fn own_generators(&self, user: &str) -> Vec<(&String, &Generator)> {
        self.sources(user)
            .into_iter()
            .filter(|(_, (_, owner))| *owner == user)
            .filter_map(|(name, (_, owner))| {
                self.own_entry(owner, name)
                    .and_then(|entry| entry.generator.as_ref())
                    .map(|generator| (name, generator))
            })
            .collect()
    }

    /// `topoSplit` over `generatorEdges`: the order one user's generators run
    /// in, and those no order reaches because they are in or after a cycle.
    fn generator_order(&self, user: &str) -> (Vec<&String>, Vec<&String>) {
        let generating = self.own_generators(user);
        let mut producers: BTreeMap<&str, &String> = BTreeMap::new();
        for (name, generator) in &generating {
            producers.insert(name.as_str(), *name);
            for file in generator.files.keys() {
                producers.insert(file.as_str(), *name);
            }
        }
        let mut waiting: Vec<(&String, BTreeSet<&String>)> = generating
            .iter()
            .map(|(name, generator)| {
                let after = generator
                    .dependencies()
                    .iter()
                    .filter_map(|dependency| producers.get(dependency.as_str()).copied())
                    .filter(|producer| producer != name)
                    .collect();
                (*name, after)
            })
            .collect();
        let mut order: Vec<&String> = Vec::with_capacity(waiting.len());
        loop {
            let (ready, rest): (Vec<_>, Vec<_>) = waiting
                .into_iter()
                .partition(|(_, after)| after.iter().all(|name| order.contains(name)));
            if ready.is_empty() {
                return (order, rest.into_iter().map(|(name, _)| name).collect());
            }
            order.extend(ready.into_iter().map(|(name, _)| name));
            waiting = rest;
        }
    }

    /// Every generator declared, by the name of the entry it is declared on.
    fn generators(&self) -> impl Iterator<Item = (&String, &Generator)> {
        self.users
            .values()
            .flat_map(|person| person.private.iter())
            .chain(self.catalogue.iter())
            .filter_map(|(name, entry)| entry.generator.as_ref().map(|generator| (name, generator)))
    }
}

/// `entryKey`, with the refusal for binary and age judged beforehand.
pub(super) fn entry_key(entry: &Entry, name: &str) -> String {
    if entry.format == "binary" || entry.format == "age" {
        String::new()
    } else {
        entry.sops_key.clone().unwrap_or_else(|| name.to_owned())
    }
}

/// `entryFile`.
pub(super) fn entry_file(legacy_file: &str, entry: &Entry, name: &str) -> String {
    if entry.format == "yaml" && !entry_key(entry, name).is_empty() {
        legacy_file.to_owned()
    } else {
        format!("{}/{name}.{}", dir_of(legacy_file), entry.format)
    }
}

pub(super) struct Refuse<'a> {
    pub(super) file: &'a str,
}

impl Refuse<'_> {
    pub(super) fn at(&self, table: impl Into<String>, rule: impl Into<String>) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: table.into(),
            rule: rule.into(),
        }
    }
}

/// `storageViolations`.
fn storage_violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    let storage = &registry.storage;
    let roots = [
        ("encrypted", &storage.encrypted),
        ("plaintext_outputs", &storage.plaintext_outputs),
        ("generator_records", &storage.generator_records),
    ];
    for (name, root) in roots {
        let well_formed = !root.is_empty()
            && !root.starts_with('/')
            && !root.ends_with('/')
            && !root.split('/').any(|part| part == "..")
            && !root.contains(['\n', '\t'])
            && !super::policy::leaves_a_comment(root);
        if !well_formed {
            return Err(refuse.at(
                "[storage]",
                format!(
                    "`{name}` is not a repository-relative directory path; a storage root is non-empty, does not begin with '/', does not end with '/', and carries no '..' component and no control character or line break"
                ),
            ));
        }
    }
    let overlap = |a: &str, b: &str| {
        a == b || b.starts_with(&format!("{a}/")) || a.starts_with(&format!("{b}/"))
    };
    for (first, second) in [(0_usize, 1_usize), (0, 2), (1, 2)] {
        if let (Some((a, a_root)), Some((b, b_root))) = (roots.get(first), roots.get(second))
            && overlap(a_root, b_root)
        {
            return Err(refuse.at(
                "[storage]",
                format!("`{a}` and `{b}` overlap; the three storage roots must be disjoint trees"),
            ));
        }
    }
    Ok(())
}

/// The rules of `violationsIn` a declaration file can reach, in its order.
fn violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    // subjectNameCollision
    if let Some(name) = registry
        .recovery_keys
        .keys()
        .find(|name| registry.users.contains_key(*name))
    {
        return Err(refuse.at(
            format!("[recovery_keys.{name}]"),
            format!(
                "'{name}' is declared in [users] too; users and recovery keys share one name space"
            ),
        ));
    }
    // anchorConflict
    let mut anchors: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (user, person) in &registry.users {
        for (anchor, recovery) in &person.recovery {
            anchors
                .entry(anchor.clone())
                .or_default()
                .insert(&recovery.key);
        }
        if let Some(recipient) = &person.recipient {
            anchors
                .entry(format!("{user}-safix"))
                .or_default()
                .insert(recipient);
        }
    }
    for (n, m) in &registry.fleet.machines {
        if let Some(key) = &m.recipient {
            anchors.entry(format!("{n}-safix")).or_default().insert(key);
        }
    }
    for o in registry.fleet.organizations.values() {
        for (n, c) in &o.custody {
            anchors.entry(n.clone()).or_default().insert(&c.key);
        }
    }
    for (name, key) in &registry.recovery_keys {
        anchors
            .entry(recovery_anchor(name))
            .or_default()
            .insert(&key.recipient);
    }
    if let Some((anchor, _)) = anchors.iter().find(|(_, keys)| keys.len() > 1) {
        return Err(refuse.at(
            "[users]",
            format!(
                "the declarations give the recipient policy anchor '{anchor}' more than one key"
            ),
        ));
    }
    for (owner, person) in &registry.users {
        for (grantee, granted) in &person.shared_with {
            // noRecipientKey
            if registry
                .users
                .get(grantee)
                .is_some_and(|other| recipients_of(other).is_empty())
            {
                let name = granted.iter().next().map_or("", String::as_str);
                return Err(refuse.at(
                    format!("[users.{grantee}]"),
                    format!("'{name}' of {owner} is shared with {grantee}, whose recipient is not set, so no copy can be encrypted to them"),
                ));
            }
        }
    }
    for (owner, name) in registry.owned() {
        let person = registry.users.get(owner);
        if person.is_some_and(|person| person.recipient.is_none()) {
            let message = if registry.is_shared(owner, name) {
                // keylessCarrier
                format!(
                    "carries '{name}', which is shared, but its recipient is not set, so no copy can be encrypted to them"
                )
            } else {
                // ownerWithoutRecipient
                format!(
                    "holds '{name}', but its recipient is not set, so {} has no recipient to encrypt it to",
                    registry.audience_file(&registry.audience_of(owner, name))
                )
            };
            return Err(refuse.at(format!("[users.{owner}]"), message));
        }
    }
    recovery_key_violations(refuse, registry)?;
    entry_violations(refuse, registry)
}

/// `recoveryAnchorOf`: the policy anchor one recovery key renders under.
pub(crate) fn recovery_anchor(name: &str) -> String {
    format!("{name}-recovery")
}

/// `emptyRecoveryNote` and `sharedRecoveryRecipient`.
fn recovery_key_violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    if !registry.recovery_keys.is_empty() {
        for (user, person) in &registry.users {
            for key in recipients_of(person) {
                declared
                    .entry(crate::recipient::identity(&key))
                    .or_insert_with(|| format!("[users.{user}]"));
            }
        }
        for (table, key, _) in registry.fleet.keys() {
            declared.insert(crate::recipient::identity(key), table);
        }
    }
    for (name, key) in &registry.recovery_keys {
        let at = format!("[recovery_keys.{name}]");
        if key.note.trim().is_empty() {
            return Err(refuse.at(
                at,
                "`note` is empty; say where the key is kept, because the note is what finds it when it is needed",
            ));
        }
        let identity = crate::recipient::identity(&key.recipient);
        if let Some(elsewhere) = declared.get(&identity) {
            return Err(refuse.at(
                at,
                format!("declares a recipient that {elsewhere} also declares; a recovery key opens only the entries that name it, so mint a key of its own"),
            ));
        }
        declared.insert(identity, at);
    }
    Ok(())
}

/// The rules of `violationsIn` about entries and files, in its order.
fn retirement_consumers(
    refuse: &Refuse<'_>,
    registry: &Registry,
    owner: &str,
    name: &String,
    entry: &Entry,
    reopen: bool,
) -> Result<()> {
    for (user, person) in &registry.users {
        for (at, scope) in &person.personal_scopes {
            if scope.force.contains_key(name)
                || (!scope.omit.contains_key(name)
                    && (scope.add.contains_key(name)
                        || registry
                            .sources(user)
                            .get(name)
                            .is_some_and(|(_, o)| o.as_str() == owner)))
            {
                return Err(refuse.at(name, format!("machine_stores_only conflicts with users.{user}.{at}. Use safix rotate --retire instead.")));
            }
        }
    }
    let person = registry
        .users
        .get(owner)
        .ok_or_else(|| refuse.at(name, "unknown credential owner"))?;
    let mut installed = false;
    for (reference, granted) in &person.shared_with {
        if !granted.contains(name) {
            continue;
        }
        for (leaf, service) in registry.fleet.routes(reference) {
            let Some(machine) = registry.fleet.machines.get(leaf) else {
                continue;
            };
            installed = true;
            let output = service.map_or_else(|| name.clone(), |s| format!("{s}/{name}"));
            let units = !entry.restart_units.is_empty()
                || !entry.reload_units.is_empty()
                || machine.requires_action(&output);
            if units == reopen {
                return Err(refuse.at(name, format!("{leaf}: set readers_reopen_file = true only when no restart or reload is declared and every reader reopens the file. Otherwise use safix rotate --retire.")));
            }
        }
    }
    if !installed {
        return Err(refuse.at(
            name,
            "automatic_retirement needs at least one installing machine",
        ));
    }
    Ok(())
}

fn entry_violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    // entryErrors
    for (owner, name) in registry.owned() {
        if let Some(entry) = registry.own_entry(owner, name)
            && let Some(policy) = entry.retirement
        {
            let Some(generator) = &entry.generator else {
                return Err(refuse.at(name, "automatic_retirement needs a service generator"));
            };
            if entry.intermediary
                || !generator
                    .service
                    .as_ref()
                    .is_some_and(crate::model::Service::overlaps)
            {
                return Err(refuse.at(name, "automatic_retirement needs generate.service.retire or two database logins and at least one installing machine"));
            }
            retirement_consumers(
                refuse,
                registry,
                owner,
                name,
                entry,
                policy.readers_reopen_file,
            )?;
            for (part, file) in &generator.files {
                if file.secret {
                    let output = registry
                        .own_entry(owner, part)
                        .ok_or_else(|| refuse.at(part, "unknown credential output"))?;
                    retirement_consumers(
                        refuse,
                        registry,
                        owner,
                        part,
                        output,
                        policy.readers_reopen_file,
                    )?;
                }
            }
        }
        if let Some(entry) = registry.own_entry(owner, name)
            && (entry.format == "binary" || entry.format == "age")
            && entry.sops_key.as_deref().is_some_and(|key| !key.is_empty())
        {
            return Err(refuse.at(
                format!("'{name}'"),
                format!("uses {}, which requires an empty sops_key", entry.format),
            ));
        }
    }
    // undefinedRotationPolicy
    for (owner, name) in registry.owned() {
        if let Some(policy) = registry
            .own_entry(owner, name)
            .and_then(|entry| entry.rotation.as_ref())
            && !registry.rotation.contains_key(policy)
        {
            return Err(refuse.at(
                format!("'{name}'"),
                format!("names rotation policy '{policy}', which [rotation] does not declare"),
            ));
        }
    }
    recipient_violations(refuse, registry)?;
    file_violations(refuse, registry)
}

/// `recipientErrors`.
fn recipient_violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    // recipientErrors
    for (table, recipients) in recipients_by_table(registry) {
        if recipients.iter().any(|(key, _)| !valid_recipient(key)) {
            return Err(refuse.at(
                table,
                "declares an unsafe recipient or a PGP fingerprint that is not uppercase full-length hexadecimal",
            ));
        }
    }
    // recipientKindErrors
    for (table, recipients) in recipients_by_table(registry) {
        for (key, primary) in recipients {
            match crate::recipient::declaration_rule(key, &registry.age_plugins, primary) {
                Some(crate::recipient::DeclarationRule::Undeclared(plugin)) => {
                    return Err(refuse.at(
                        table,
                        format!(
                            "names a recipient of the age plugin '{plugin}', which [age_plugins] does not declare"
                        ),
                    ));
                }
                Some(crate::recipient::DeclarationRule::InteractivePrimary) => {
                    return Err(refuse.at(
                        table,
                        "declares as its own recipient one that needs a person present to decrypt; it belongs among its recovery recipients",
                    ));
                }
                None => {}
            }
        }
    }
    Ok(())
}

/// Every table declaring recipients, with each recipient and whether it is a
/// person's own rather than a recovery one.
fn recipients_by_table(registry: &Registry) -> impl Iterator<Item = (String, Vec<(&str, bool)>)> {
    let people = registry.users.iter().map(|(user, person)| {
        let recovery = person.recovery.values();
        let recipients = person
            .recipient
            .iter()
            .map(|key| (key.as_str(), true))
            .chain(recovery.map(|recovery| (recovery.key.as_str(), false)))
            .collect();
        (format!("[users.{user}]"), recipients)
    });
    let keys = registry.recovery_keys.iter().map(|(name, key)| {
        (
            format!("[recovery_keys.{name}]"),
            vec![(key.recipient.as_str(), false)],
        )
    });
    people
        .chain(keys)
        .chain(registry.fleet.keys().map(|(t, k, p)| (t, vec![(k, p)])))
}

/// `formatAudienceErrors`, `fileCollisions` and `storageViolations`.
fn file_violations(refuse: &Refuse<'_>, registry: &Registry) -> Result<()> {
    // formatAudienceErrors
    for (owner, name) in registry.owned() {
        if let Some(entry) = registry.own_entry(owner, name)
            && entry.format == "age"
            && registry
                .audience_recipients(&registry.audience_of(owner, name))
                .iter()
                .any(|key| is_pgp(key))
        {
            return Err(refuse.at(
                format!("'{name}'"),
                "uses raw age, which cannot encrypt to PGP recipients",
            ));
        }
    }
    // fileCollisions
    let mut claims: BTreeMap<String, BTreeSet<(Vec<String>, String, bool)>> = BTreeMap::new();
    for row in audience_rows(registry) {
        claims
            .entry(row.file)
            .or_default()
            .insert((row.audience, row.format, row.legacy));
    }
    if let Some((file, _)) = claims.iter().find(|(_, claimed)| claimed.len() > 1) {
        return Err(refuse.at(
            "[profiles]",
            format!("{file} is claimed by incompatible documents or audiences"),
        ));
    }
    storage_violations(refuse, registry)
}

/// `audienceRows`.
fn audience_rows(registry: &Registry) -> Vec<AudienceRow> {
    registry
        .owned()
        .filter_map(|(owner, name)| {
            let entry = registry.own_entry(owner, name)?;
            let audience = registry.audience_of(owner, name);
            let file = entry_file(&registry.audience_file(&audience), entry, name);
            Some(AudienceRow {
                dir: dir_of(&file),
                legacy: entry.format == "yaml" && !entry_key(entry, name).is_empty(),
                recipients: registry.audience_recipients(&audience),
                format: entry.format.clone(),
                audience,
                file,
            })
        })
        .collect()
}

/// The typed half of `typedShape`, for one generator, returning its options
/// with every default written out.
fn script_shape(refuse: &Refuse<'_>, name: &str, generator: &Generator) -> Result<()> {
    let bad = |message: &str| refuse.at(format!("'{name}'"), message);
    if generator.tags.iter().any(|tag| !super::names::is_name(tag)) {
        return Err(bad("invalid generator tag"));
    }
    if generator.files.values().any(|file| file.output.is_some()) {
        return Err(bad("a script's files take no typed output role"));
    }
    for (key, prompt) in &generator.prompts {
        if prompt.persist && key != name {
            let Some(file) = generator.files.get(key) else {
                return Err(bad("a persisted prompt must name an output"));
            };
            if !file.secret && matches!(prompt.kind.as_str(), "hidden" | "multiline-hidden") {
                return Err(bad("a hidden prompt cannot be published"));
            }
        }
    }
    let script = &generator.script;
    let persisted = std::iter::once(name)
        .chain(generator.files.keys().map(String::as_str))
        .all(|key| generator.prompts.get(key).is_some_and(|p| p.persist));
    if !(persisted || script.contains("$out") || script.contains("${out}")) {
        return Err(bad("a script must write its outputs under $out"));
    }
    if ["$in_", "${in_", "$out_name", "${out_name}"]
        .iter()
        .any(|word| script.contains(word))
    {
        return Err(bad(
            "a script reads $in and writes $out; $out_name belongs to validation",
        ));
    }
    Ok(())
}

fn service_shape(refuse: &Refuse<'_>, at: &str, generator: &Generator) -> Result<()> {
    if let Some(service) = &generator.service {
        if service.client.is_some() {
            return service
                .validate_builtin(
                    generator.kind,
                    &generator.options,
                    generator
                        .files
                        .values()
                        .map(|f| (f.output.as_deref(), f.secret)),
                    generator.network
                        || !generator.prompts.is_empty()
                        || !generator.dependencies.is_empty(),
                )
                .map_err(|reason| refuse.at(at, reason));
        }
        let local = matches!(
            generator.kind,
            Some(
                TypedKind::Password
                    | TypedKind::Passphrase
                    | TypedKind::Hex
                    | TypedKind::Base64
                    | TypedKind::Uuid
                    | TypedKind::Mnemonic
                    | TypedKind::SshPrivateKey
                    | TypedKind::WireguardPrivateKey
                    | TypedKind::RsaPrivateKey
                    | TypedKind::AgeIdentity
                    | TypedKind::X509Identity
            )
        );
        if (!local && generator.kind != Some(TypedKind::Command))
            || !generator.prompts.is_empty()
            || !generator.dependencies.is_empty()
            || (generator.network && service.retire.is_none())
            || (!generator.network && service.change.is_none())
            || service.verify.as_ref().is_none_or(String::is_empty)
            || service.database.is_some()
            || service
                .create
                .as_ref()
                .is_some_and(|s| s.is_empty() || generator.network)
            || service.change.as_ref().is_some_and(String::is_empty)
            || service.retire.as_ref().is_some_and(String::is_empty)
            || service.runtime_inputs.iter().any(String::is_empty)
        {
            return Err(refuse.at(at, "service rotation needs a random value, command or key pair, nonempty scripts and tool names, verify and change; a network command needs retire and may omit change"));
        }
    }
    Ok(())
}

fn typed_shape(refuse: &Refuse<'_>, name: &str, generator: &Generator) -> Result<Options> {
    let at = format!("'{name}'");
    service_shape(refuse, &at, generator)?;
    let Some(typed) = generator.kind else {
        script_shape(refuse, name, generator)?;
        return Ok(Options::new());
    };
    let kind = typed.as_str();
    let effective = options::effective(typed, &generator.options)
        .map_err(|rule| refuse.at(&at, format!("its generator: {rule}")))?;
    let command = typed == TypedKind::Command;
    if !command && generator.network {
        return Err(refuse.at(&at, format!("is a typed {kind} generator and takes no network grant; only command runs a fragment of its own")));
    }
    if let Some(tag) = generator
        .tags
        .iter()
        .find(|tag| !super::names::is_name(tag))
    {
        return Err(refuse.at(&at, format!("carries the tag '{tag}', which is not [a-z0-9][a-z0-9_-]* and so cannot be named on the command line")));
    }
    if !command && generator.runtime_inputs != ["coreutils"] {
        return Err(refuse.at(&at, format!("is a typed {kind} generator and takes no runtime_inputs; only command runs a fragment of its own")));
    }
    let roles = if generator
        .service
        .as_ref()
        .is_some_and(|s| s.database.is_some())
    {
        &["login"][..]
    } else {
        options::roles(typed)
    };
    let mut claimed: BTreeMap<&str, &String> = BTreeMap::new();
    for (file, record) in &generator.files {
        let Some(role) = record.output.as_deref() else {
            return Err(refuse.at(
                &at,
                format!(
                    "names '{file}' in generate.files without an output role; type {kind} writes {}",
                    if roles.is_empty() {
                        "no further output".to_owned()
                    } else {
                        format!("only its roles: {}", roles.join(", "))
                    }
                ),
            ));
        };
        if !roles.contains(&role) {
            return Err(refuse.at(
                &at,
                format!(
                    "gives '{file}' the output role '{role}', which type {kind} does not have; it has {}",
                    if roles.is_empty() { "none".to_owned() } else { roles.join(", ") }
                ),
            ));
        }
        if let Some(first) = claimed.insert(role, file) {
            return Err(refuse.at(
                &at,
                format!(
                    "names the output role '{role}' on more than one file: '{first}' and '{file}'"
                ),
            ));
        }
        if options::is_private_role(role) && !record.secret {
            return Err(refuse.at(
                &at,
                format!("publishes '{file}' with secret = false, but its role '{role}' is private material and stays encrypted"),
            ));
        }
    }
    Ok(effective)
}

/// The rules of `generatorViolations` a declaration file can reach: per
/// user, every output held and claimed once and agreeing on sharing; per
/// generator, `typedShape`.
fn generator_violations(
    refuse: &Refuse<'_>,
    registry: &Registry,
) -> Result<BTreeMap<String, Options>> {
    for user in registry.users.keys() {
        let placed = registry.sources(user);
        let generator_of = |name: &String| {
            placed
                .get(name)
                .and_then(|(_, owner)| registry.own_entry(owner, name))
                .and_then(|entry| entry.generator.as_ref())
        };
        let mut claims: BTreeMap<&String, &String> = BTreeMap::new();
        for name in placed.keys() {
            let Some(generator) = generator_of(name) else {
                continue;
            };
            let at = format!("'{name}'");
            for file in generator.files.keys() {
                if !placed.contains_key(file) {
                    return Err(refuse.at(
                        &at,
                        format!("names '{file}' in generate.files, which {user} does not hold"),
                    ));
                }
                if file == *name {
                    return Err(refuse.at(&at, "names itself in generate.files; the entry a generator is declared on is already one of its outputs"));
                }
                if generator_of(file).is_some() {
                    return Err(refuse.at(&at, format!("names '{file}' in generate.files, and '{file}' is generated itself; one value cannot have two producers")));
                }
                if let Some(first) = claims.insert(file, name) {
                    return Err(refuse.at(
                        &at,
                        format!("names '{file}' in generate.files, which '{first}' names too"),
                    ));
                }
            }
            let shared = |output: &String| {
                placed
                    .get(output)
                    .is_some_and(|(_, owner)| registry.is_shared(owner, output))
            };
            let first = shared(name);
            if generator.files.keys().any(|file| shared(file) != first) {
                return Err(refuse.at(&at, "writes outputs that disagree about sharing; a generator's outputs must agree on shared custody"));
            }
        }
        // recoverablePublic
        for (name, (_, owner)) in &placed {
            let published = placed.keys().any(|other| {
                generator_of(other)
                    .and_then(|generator| generator.files.get(*name))
                    .is_some_and(|file| !file.secret)
            });
            if published
                && *owner == user
                && registry
                    .own_entry(owner, name)
                    .is_some_and(|entry| !entry.recoverable_by.is_empty())
            {
                return Err(refuse.at(
                    format!("'{name}'"),
                    "names recovery keys in `recoverable_by`, but it is a public output of a generator, stored in the clear, so there is no encrypted file for them to open; drop `recoverable_by`",
                ));
            }
        }
    }
    let mut effective = BTreeMap::new();
    for (name, generator) in registry.generators() {
        effective.insert(name.clone(), typed_shape(refuse, name, generator)?);
    }
    for user in registry.users.keys() {
        source_violations(refuse, registry, user)?;
    }
    Ok(effective)
}

/// The rules of `generatorViolations` about the entries a typed generator
/// derives its value from: `unknownDependency`, `selfDependency`,
/// `widenedAudience` and `cyclic`.
fn source_violations(refuse: &Refuse<'_>, registry: &Registry, user: &String) -> Result<()> {
    let placed = registry.sources(user);
    for (name, generator) in registry.own_generators(user) {
        let at = format!("'{name}'");
        if let Some(service) = &generator.service {
            let mut inputs = BTreeSet::new();
            for key in &service.uses {
                if key == name
                    || generator.files.contains_key(key)
                    || !placed.contains_key(key)
                    || !inputs.insert(key.replace('-', "_"))
                {
                    return Err(refuse.at(&at, format!("generate.service.uses requires distinct entries held by {user}, not outputs of this generator")));
                }
            }
        }
        let recipients = |owner: &str, entry: &str| {
            registry.audience_recipients(&registry.audience_of(owner, entry))
        };
        for source in generator.dependencies() {
            if source == *name || generator.files.contains_key(&source) {
                return Err(refuse.at(
                    &at,
                    "names itself as a source; a generator cannot read an output of its own run",
                ));
            }
            let Some((_, (_, owner))) = placed.get_key_value(&source) else {
                return Err(refuse.at(
                    &at,
                    format!("derives its value from '{source}', which {user} does not hold; name {user} in its `shared_with`"),
                ));
            };
            if registry.published(&source, &placed) {
                continue;
            }
            let readers = recipients(owner, &source);
            let beyond: Vec<String> = registry
                .audience_of(user, name)
                .into_iter()
                .filter(|member| {
                    registry
                        .audience_recipients(std::slice::from_ref(member))
                        .iter()
                        .any(|key| !readers.contains(key))
                })
                .collect();
            if !beyond.is_empty() {
                return Err(refuse.at(
                    &at,
                    format!(
                        "derives its value from '{source}' and is read by {}, who cannot read '{source}'; a derived value reaches nobody its sources do not reach",
                        beyond.join(", ")
                    ),
                ));
            }
        }
    }
    let (_, stuck) = registry.generator_order(user);
    if stuck.is_empty() {
        return Ok(());
    }
    let named: Vec<String> = stuck.iter().map(|name| format!("'{name}'")).collect();
    Err(refuse.at(
        format!("[users.{user}]"),
        format!(
            "holds a cycle of generators among {}; nothing can run first, so nothing runs",
            named.join(", ")
        ),
    ))
}

/// Judge the registry and resolve it.
pub(crate) fn resolve<'r>(file: &str, registry: &'r Registry) -> Result<Resolved<'r>> {
    let refuse = Refuse { file };
    violations(&refuse, registry)?;
    registry.validate_subjects(&refuse)?;
    registry.validate_vault(&refuse)?;
    let options = generator_violations(&refuse, registry)?;
    let mut audiences = BTreeMap::new();
    for row in audience_rows(registry) {
        audiences.entry(row.file.clone()).or_insert(row);
    }
    let resolved = Resolved {
        registry,
        audiences,
        options,
    };
    resolved.validate_extra(&refuse)?;
    Ok(resolved)
}

/// An option as the projection carries it.
fn option_json(value: &OptionValue) -> Value {
    match value {
        OptionValue::Bool(flag) => json!(flag),
        OptionValue::Int(number) => json!(number),
        OptionValue::Str(text) => json!(text),
        OptionValue::List(items) => json!(items),
    }
}

/// A set of options as the projection carries them.
pub(crate) fn options_json(options: &BTreeMap<String, OptionValue>) -> Value {
    Value::Object(
        options
            .iter()
            .map(|(name, value)| (name.clone(), option_json(value)))
            .collect(),
    )
}

impl Resolved<'_> {
    /// `placementsIn`.
    pub(crate) fn placements(&self) -> Value {
        let registry = self.registry;
        let mut users = Map::new();
        for user in registry.users.keys() {
            let sources = registry.sources(user);
            let mut placements = Map::new();
            for (name, (origin, owner)) in &sources {
                if let Some(entry) = registry.own_entry(owner, name) {
                    placements.insert(
                        (*name).clone(),
                        self.placement(origin, owner, name, entry, &sources),
                    );
                }
            }
            users.insert(user.clone(), Value::Object(placements));
        }
        Value::Object(users)
    }

    /// The `generator` of one placement: the typed record with its options
    /// written out, and `share` true when every output is shared for the
    /// user this placement belongs to.
    fn generator(
        &self,
        name: &str,
        generator: &Generator,
        sources: &BTreeMap<&String, (&'static str, &String)>,
    ) -> Value {
        let registry = self.registry;
        let shared = |output: &str| {
            sources
                .iter()
                .find(|(held, _)| held.as_str() == output)
                .is_some_and(|(held, (_, owner))| registry.is_shared(owner, held))
        };
        let share = shared(name) && generator.files.keys().all(|file| shared(file));
        let runtime_inputs: Vec<&str> = generator
            .kind
            .and_then(options::runtime_inputs_of)
            .map_or_else(
                || {
                    generator
                        .runtime_inputs
                        .iter()
                        .map(String::as_str)
                        .collect()
                },
                <[&str]>::to_vec,
            );
        let files: Map<String, Value> = generator
            .files
            .iter()
            .map(|(file, record)| {
                (
                    file.clone(),
                    json!({ "output": record.output, "secret": record.secret }),
                )
            })
            .collect();
        let prompts: Map<String, Value> = generator
            .prompts
            .iter()
            .map(|(key, prompt)| {
                (
                    key.clone(),
                    json!({
                        "type": prompt.kind,
                        "description": prompt.description,
                        "persist": prompt.persist,
                    }),
                )
            })
            .collect();
        let mut projected = json!({
            "dependencies": generator.dependencies(),
            "description": null,
            "files": files,
            "network": generator.network,
            "tags": generator.tags,
            "options": self.options.get(name).map_or(Value::Null, options_json),
            "prompts": prompts,
            "runtimeInputs": runtime_inputs,
            "script": generator.script,
            "share": share,
            "type": generator.kind.map(TypedKind::as_str),
            "validation": generator.validation,
        });
        if let (Some(service), Value::Object(fields)) = (&generator.service, &mut projected) {
            fields.insert("service".to_owned(), json!(service));
        }
        projected
    }

    fn placement(
        &self,
        origin: &str,
        owner: &str,
        name: &str,
        entry: &Entry,
        sources: &BTreeMap<&String, (&'static str, &String)>,
    ) -> Value {
        let registry = self.registry;
        let audience = registry.audience_of(owner, name);
        let shared = registry.is_shared(owner, name);
        let records = &registry.storage.generator_records;
        let record = if shared {
            format!("{records}/shared/{}/{name}", audience.join(SEPARATOR))
        } else {
            format!("{records}/{owner}/{name}")
        };
        let audience_record = (entry.format == "age").then(|| format!("{record}.audience"));
        let public = registry.published(name, sources).then(|| {
            let root = &registry.storage.plaintext_outputs;
            match audience.as_slice() {
                [one] => format!("{root}/users/{one}/{name}/value"),
                _ => format!("{root}/shared/{}/{name}/value", audience.join(SEPARATOR)),
            }
        });
        let rotation = entry.rotation.as_ref().and_then(|policy| {
            let mut resolved = json!(registry.rotation.get(policy)?);
            resolved
                .as_object_mut()?
                .insert("policy".to_owned(), json!(policy));
            Some(resolved)
        });
        let vault = registry.fleet.vault.is_some();
        let file = entry_file(&registry.audience_file(&audience), entry, name);
        let key = entry_key(entry, name);
        let stamp = format!("{record}.stamps");
        let mut placement = json!({
            "origin": origin,
            "owner": owner,
            "file": registry.document(&file, &entry.format),
            "shared": shared,
            "format": entry.format,
            "neededFor": entry.needed_for,
            "delivery": entry.delivery,
            "intermediary": entry.intermediary,
            "restartUnits": entry.restart_units,
            "reloadUnits": entry.reload_units,
            "key": registry.field(&file, &key),
            "public": public.as_ref().map(|p| registry.stored_path("public", p)),
            "definitionRecord": registry.stored_path("state", &record),
            "logicalFile": vault.then_some(&file),
            "logicalKey": vault.then_some(&key),
            "logicalPublic": vault.then_some(&public),
            "logicalRecord": vault.then_some(&record),
            "stampRecord": registry.stored_path("stamps", &stamp),
            "logicalStamp": vault.then_some(&stamp),
            "audienceRecord": audience_record.as_ref().map(|p| registry.stored_path("audience", p)),
            "logicalAudience": vault.then_some(&audience_record),
            "rotation": rotation,
            "generator": entry.generator.as_ref().map(|generator| self.generator(name, generator, sources)),
        });
        if let Some(fields) = placement.as_object_mut() {
            if let Some(policy) = entry.retirement
                && let Some(Value::Object(generator)) = fields.get_mut("generator")
            {
                generator.insert("automaticRetirement".to_owned(), json!(policy));
            }
            if let Some(date) = &entry.expires {
                fields.insert("expires".to_owned(), json!(date));
            }
            if !entry.recoverable_by.is_empty() {
                fields.insert("recoverableBy".to_owned(), json!(entry.recoverable_by));
            }
            if entry.accept_unencrypted_boot {
                fields.insert("acceptUnencryptedBoot".to_owned(), Value::Bool(true));
            }
        }
        placement
    }

    /// `audiencesIn`.
    pub(crate) fn audiences(&self) -> Value {
        self.documents()
    }

    /// The governed roots and the required and extra documents they cover.
    pub(crate) fn governed_files(&self) -> Value {
        let registry = self.registry;
        let files: BTreeSet<_> = self
            .audiences
            .values()
            .map(|row| registry.document(&row.file, &row.format))
            .collect();
        let extra = registry.fleet.extra_governed_files.as_ref();
        let managed: BTreeSet<_> = files.iter().chain(extra.into_iter().flatten()).collect();
        let vault = registry.fleet.vault.is_some();
        let mut governed = json!({
            "encryptedRoot": if vault { "secrets" } else { &registry.storage.encrypted },
            "extra": extra.map_or_else(||json!([]),|e|json!(e)),
            "managed": managed,
            "readableRoot": vault.then_some(&registry.storage.encrypted),
            "required": files,
            "publicRoot": if vault { "public" } else { &registry.storage.plaintext_outputs },
            "recordsRoot": if vault { "state" } else { &registry.storage.generator_records },
        });
        let keys = &self.registry.recovery_keys;
        if !keys.is_empty()
            && let Some(fields) = governed.as_object_mut()
        {
            let notes: Map<String, Value> = keys
                .iter()
                .map(|(name, key)| (name.clone(), json!(key.note)))
                .collect();
            fields.insert("recoveryKeys".to_owned(), Value::Object(notes));
        }
        governed
    }

    /// `subject -> every key that subject holds`: people and recovery keys.
    pub(crate) fn recipients(&self) -> Value {
        Value::Object(
            self.registry
                .users
                .iter()
                .map(|(user, person)| (user.clone(), json!(recipients_of(person))))
                .chain(
                    self.registry
                        .fleet
                        .machines
                        .iter()
                        .map(|(n, m)| (n.clone(), json!(m.recipient.iter().collect::<Vec<_>>()))),
                )
                .chain(self.registry.fleet.organizations.keys().map(|n| {
                    (
                        n.clone(),
                        json!(self.registry.fleet.custody(n).collect::<Vec<_>>()),
                    )
                }))
                .chain(
                    self.registry
                        .recovery_keys
                        .iter()
                        .map(|(name, key)| (name.clone(), json!([key.recipient]))),
                )
                .collect(),
        )
    }

    pub(crate) fn delegation(&self) -> Value {
        self.registry.delegation()
    }

    /// `generatorPlanIn`: a typed generator reads the entries its options name,
    /// and a generator that asks reads its own prompt. A grantee reads a
    /// granted value and never runs its owner's generator, so a person's plan
    /// holds the generators they own and no other.
    pub(crate) fn generator_plan(&self) -> Value {
        let registry = self.registry;
        Value::Object(
            registry
                .users
                .keys()
                .map(|user| {
                    let generating = registry.own_generators(user);
                    let (order, _) = registry.generator_order(user);
                    let outputs: Map<String, Value> = generating
                        .iter()
                        .map(|(name, generator)| {
                            let outputs: Vec<&String> = std::iter::once(*name)
                                .chain(generator.files.keys())
                                .collect();
                            ((*name).clone(), json!(outputs))
                        })
                        .collect();
                    let inputs: Map<String, Value> = generating
                        .iter()
                        .map(|(name, generator)| {
                            let read: Map<String, Value> = generator
                                .dependencies()
                                .into_iter()
                                .map(|source| {
                                    let input = json!({ "kind": "dependency", "name": source });
                                    (source, input)
                                })
                                .chain(generator.prompts.keys().map(|key| {
                                    (key.clone(), json!({ "kind": "prompt", "name": key }))
                                }))
                                .collect();
                            ((*name).clone(), Value::Object(read))
                        })
                        .collect();
                    (
                        user.clone(),
                        json!({ "inputs": inputs, "order": order, "outputs": outputs }),
                    )
                })
                .collect(),
        )
    }

    /// `policy -> { everySeconds }`.
    pub(crate) fn rotation(&self) -> Value {
        json!(self.registry.rotation)
    }
}

/// The attributes whose value no declaration file can change.
pub(crate) fn fixed(attribute: &str) -> Option<Value> {
    Some(match attribute {
        "nameRegex" => json!(NAME_PATTERN),
        "bridge" => json!({ "clanFlake": null, "mappings": [] }),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_scale_by_their_unit() {
        assert_eq!(interval_seconds("90d"), Some(7_776_000));
        assert_eq!(interval_seconds("2w"), Some(1_209_600));
        assert_eq!(interval_seconds("1h"), Some(3600));
        for bad in ["0d", "d", "1m", "1.5d", "-1d", "", "99999999999999999999w"] {
            assert_eq!(interval_seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn recipients_are_judged_as_the_reference_judges_them() {
        assert!(valid_recipient("age1qyqszqgpqyqszqgpqyqszqgpqyqszqgp"));
        assert!(valid_recipient("ssh-ed25519 AAAAC3Nza user@host"));
        assert!(valid_recipient(&format!("pgp:{}", "A".repeat(40))));
        assert!(!valid_recipient(&format!("pgp:{}", "a".repeat(40))));
        assert!(!valid_recipient("age1x\nkeys:"));
        assert!(!valid_recipient(""));
    }

    const HEAD: &str = "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
        [users.alice]\nrecipient = \"age1fixturedeclaaa0000000000000000000000000000000000000000000000\"\n\
        [users.bob]\nrecipient = \"age1fixturedeclbbb0000000000000000000000000000000000000000000000\"\n";

    fn projection(body: &str) -> Result<super::super::Projection> {
        let file = super::super::parse(&format!("{HEAD}{body}"))?;
        super::super::resolve(&super::super::merge::Declarations::from_file(file)?)
    }

    fn placement(
        projection: &super::super::Projection,
        user: &str,
        name: &str,
    ) -> crate::model::Placement {
        let placements = projection.json(crate::nix::Attribute::Placements);
        let placement = placements
            .pointer(&format!("/{user}/{name}"))
            .expect("the placement is projected");
        serde_json::from_value(placement.clone()).unwrap()
    }

    /// The options a type needs before it can mint anything.
    fn required(kind: TypedKind) -> &'static str {
        match kind {
            TypedKind::Command => "{ command = \"date\" }",
            TypedKind::OpenpgpPrivateKey => "{ user_id = \"Alice <alice@example.org>\" }",
            TypedKind::X509Identity => "{ san = [\"dns:a.example.org\"] }",
            TypedKind::Pkcs12Keystore => "{ key = \"A\", certificate = \"B\", password = \"C\" }",
            TypedKind::ReencodedPrivateKey => "{ key = \"A\", format = \"pkcs8\" }",
            _ => "true",
        }
    }

    #[test]
    fn every_type_translates_into_a_placement_the_runtime_reads() {
        for kind in TypedKind::ALL {
            let projection = projection(&format!(
                "[profiles.default]\nA = {{ held_by = \"alice\" }}\nB = {{ held_by = \"alice\" }}\nC = {{ held_by = \"alice\" }}\n\
                 X = {{ held_by = \"alice\", type = \"{}\", generate = {} }}\n",
                kind.as_str(),
                required(kind)
            ))
            .map_err(|error| format!("{}: {error}", kind.as_str()))
            .unwrap();
            let generator = placement(&projection, "alice", "x").generator.unwrap();
            assert_eq!(generator.kind, Some(kind));
            assert_eq!(
                options::effective(kind, &generator.options).as_ref(),
                Ok(&generator.options),
                "{}: the options are not written out in full",
                kind.as_str()
            );
            assert_eq!(generator.script, "");
            assert_eq!(
                generator.runtime_inputs,
                options::runtime_inputs_of(kind).map_or_else(
                    || vec!["coreutils".to_owned()],
                    |inputs| inputs.iter().map(|input| (*input).to_owned()).collect()
                )
            );
            let plan = projection.json(crate::nix::Attribute::GeneratorPlan);
            assert_eq!(
                plan.pointer("/alice/order"),
                Some(&json!(["x"])),
                "{}",
                kind.as_str()
            );
            assert_eq!(
                plan.pointer("/bob/order"),
                Some(&json!([])),
                "{}",
                kind.as_str()
            );
        }
    }

    /// A grantee holds the granted value without running its generator: the
    /// owner's plan mints it and bob's names nothing, as `generatorPlanIn`
    /// says, so `safix generate bob` cannot replace alice's value.
    #[test]
    fn a_granted_generated_entry_is_planned_for_its_owner_alone() {
        let projection = projection(
            "[profiles.default]\n\
             TOKEN = { held_by = \"alice\", shared_with = [\"bob\"], type = \"hex\", generate = { bytes = 16 } }\n",
        )
        .unwrap();
        assert!(placement(&projection, "bob", "token").generator.is_some());
        let plan = projection.json(crate::nix::Attribute::GeneratorPlan);
        assert_eq!(plan.pointer("/alice/order"), Some(&json!(["token"])));
        assert_eq!(plan.pointer("/bob/order"), Some(&json!([])));
        assert_eq!(plan.pointer("/bob/outputs"), Some(&json!({})));
    }

    /// Sources are expanded under the profile, projected as dependencies and
    /// planned after what generates them.
    #[test]
    fn a_conversion_runs_after_its_sources_under_its_own_profile() {
        let projection = projection(
            "[profiles.default]\n\
             A_STORE = { held_by = \"alice\", type = \"pkcs12_keystore\", generate = { key = \"B_KEY\", certificate = \"CERT\", password = \"Z_PASSWORD\" } }\n\
             B_KEY = { held_by = \"alice\", type = \"reencoded_private_key\", generate = { key = \"RSA\", format = \"pkcs8\" } }\n\
             CERT = { held_by = \"alice\" }\n\
             RSA = { held_by = \"alice\", type = \"rsa_private_key\", generate = true }\n\
             Z_PASSWORD = { held_by = \"alice\", type = \"password\", generate = true }\n\
             [profiles.production]\n",
        )
        .unwrap();
        let generator = placement(&projection, "alice", "a_store--production")
            .generator
            .unwrap();
        assert_eq!(
            generator.dependencies,
            [
                "b_key--production",
                "cert--production",
                "z_password--production"
            ]
        );
        let plan = projection.json(crate::nix::Attribute::GeneratorPlan);
        assert_eq!(
            plan.pointer("/alice/order"),
            Some(&json!([
                "rsa",
                "rsa--production",
                "z_password",
                "z_password--production",
                "b_key",
                "b_key--production",
                "a_store",
                "a_store--production"
            ]))
        );
        assert_eq!(
            plan.pointer("/alice/inputs/b_key"),
            Some(&json!({ "rsa": { "kind": "dependency", "name": "rsa" } }))
        );
    }

    #[test]
    fn a_public_half_is_expanded_under_its_profile() {
        let projection = projection(
            "[profiles.default]\n\
             WG_KEY = { held_by = \"alice\", type = \"wireguard_private_key\", generate = { files = { WG_PUBLIC = { output = \"public\", secret = false } } } }\n\
             WG_PUBLIC = { held_by = \"alice\" }\n\
             [profiles.production]\n",
        )
        .unwrap();
        let generator = placement(&projection, "alice", "wg_key--production")
            .generator
            .unwrap();
        let public = generator.files.get("wg_public--production").unwrap();
        assert_eq!(public.output.as_deref(), Some("public"));
        assert!(!public.secret);
        let plan = projection.json(crate::nix::Attribute::GeneratorPlan);
        assert_eq!(
            plan.pointer("/alice/order"),
            Some(&json!(["wg_key", "wg_key--production"]))
        );
        assert_eq!(
            plan.pointer("/alice/outputs/wg_key--production"),
            Some(&json!(["wg_key--production", "wg_public--production"]))
        );
        assert_eq!(plan.pointer("/alice/inputs/wg_key"), Some(&json!({})));
        let published = placement(&projection, "alice", "wg_public--production");
        assert_eq!(
            published.public.as_deref(),
            Some("public/safix/users/alice/wg_public--production/value")
        );
        assert_eq!(placement(&projection, "alice", "wg_key").public, None);
    }

    #[test]
    fn a_files_entry_outside_the_profile_is_refused() {
        let error = projection(
            "[profiles.default]\nY = { held_by = \"alice\" }\n\
             [profiles.staging.defaults]\ninherit = false\n\
             [profiles.staging]\n\
             X = { held_by = \"alice\", type = \"wireguard_private_key\", generate = { files = { Y = { output = \"public\" } } } }\n",
        )
        .expect_err("a files entry of another profile resolved");
        assert_eq!(error.code().as_str(), "safix::declaration_invalid");
        let rendered = error.to_string();
        assert!(
            rendered.contains("`Y`") && rendered.contains("'staging'"),
            "{rendered}"
        );
    }

    #[test]
    fn command_resolves_and_refuses_only_at_generate() {
        let projection = projection(
            "[profiles.default]\nX = { held_by = \"alice\", type = \"command\", generate = { command = \"date\" } }\n",
        )
        .unwrap();
        let generator = placement(&projection, "alice", "x").generator.unwrap();
        assert!(generator.runs_a_fragment());
        assert!(!generator.network);
    }

    #[test]
    fn service_rotation_requires_overlap_for_network_issuance() {
        let issuer = r#"[profiles.default.X]
held_by = "alice"
type = "command"
[profiles.default.X.generate]
command = "issue"
network = true
[profiles.default.X.generate.service]
verify = "inspect"
network = true
"#;
        assert!(projection(issuer).is_err());
        let with_overlap = format!("{issuer}retire = \"revoke\"\n");
        let resolved = projection(&with_overlap).unwrap();
        let original = placement(&resolved, "alice", "x").generator.unwrap();
        let changed = projection(&with_overlap.replace("inspect", "probe")).unwrap();
        let edited = placement(&changed, "alice", "x").generator.unwrap();
        assert_ne!(
            crate::definition::digest(&original),
            crate::definition::digest(&edited)
        );
    }

    #[test]
    fn each_typed_rule_is_refused_as_an_invalid_declaration() {
        for body in [
            "X = { held_by = \"alice\", generate = true }",
            "X = { held_by = \"alice\", type = \"password\", generate = { length = 5000 } }",
            "X = { held_by = \"alice\", type = \"uuid\", generate = { length = 32 } }",
            "X = { held_by = \"alice\", type = \"hex\", generate = { network = true } }",
            "X = { held_by = \"alice\", type = \"hex\", generate = { runtime_inputs = [\"curl\"] } }",
            "X = { held_by = \"alice\", type = \"ssh_private_key\", generate = { files = { Y = { output = \"certificate\" } } } }\nY = { held_by = \"alice\" }",
            "X = { held_by = \"alice\", type = \"ssh_private_key\", generate = { files = { Y = {} } } }\nY = { held_by = \"alice\" }",
            "X = { held_by = \"alice\", type = \"openpgp_private_key\", generate = { user_id = \"a\", files = { Y = { output = \"public\" }, Z = { output = \"public\" } } } }\nY = { held_by = \"alice\" }\nZ = { held_by = \"alice\" }",
            "X = { held_by = \"alice\", type = \"x509_identity\", generate = { san = [\"dns:a.example.org\"], files = { Y = { output = \"private_key\", secret = false } } } }\nY = { held_by = \"alice\" }",
            "X = { held_by = \"alice\", type = \"wireguard_private_key\", generate = { files = { Y = { output = \"public\" } } } }\nY = { held_by = \"bob\" }",
            "X = { held_by = \"alice\", type = \"wireguard_private_key\", generate = { files = { X = { output = \"public\" } } } }",
            "X = { held_by = \"alice\", type = \"wireguard_private_key\", generate = { files = { Y = { output = \"public\" } } } }\nY = { held_by = \"alice\", type = \"hex\", generate = true }",
            "X = { carried_by = [\"alice\"], shared = true, type = \"wireguard_private_key\", generate = { files = { Y = { output = \"public\" } } } }\nY = { carried_by = [\"alice\"] }",
            "A = { held_by = \"alice\" }\nX = { type = \"password\", extract = { format = \"json\", pointer = \"/a\" }, from = \"A\", generate = true }",
        ] {
            let error = projection(&format!("[profiles.default]\n{body}\n")).expect_err(body);
            assert_eq!(
                error.code().as_str(),
                "safix::declaration_invalid",
                "{body}: {error}"
            );
        }
    }

    const ALICE: &str = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
    const BOB: &str = "age1fixturedeclbbb0000000000000000000000000000000000000000000000";

    const CUSTODY: &str = "[profiles.default]\n\
        OWN = { held_by = \"alice\" }\n\
        HELD = { held_by = \"alice\", shared_with = [\"bob\"] }\n\
        EACH = { carried_by = [\"alice\", \"bob\"] }\n\
        [profiles.production]\n\
        OWN = { held_by = \"alice\", rotation = \"monthly\" }\n\
        [rotation.monthly]\nevery = \"30d\"\n";

    fn placements() -> crate::model::Placements {
        serde_json::from_value(
            projection(CUSTODY)
                .unwrap()
                .json(crate::nix::Attribute::Placements),
        )
        .unwrap()
    }

    fn file_of(placements: &crate::model::Placements, user: &str, name: &str) -> String {
        placements
            .held_by(user)
            .and_then(|held| held.get(name))
            .unwrap()
            .file
            .clone()
    }

    /// Placements, worked out by hand from the storage layout rather than
    /// read off either resolver: a defect both resolvers share still fails
    /// here.
    #[test]
    fn a_value_lands_in_the_file_its_audience_names() {
        let placements = placements();
        let alice = "secrets/safix/users/alice/secrets.yaml";
        let bob = "secrets/safix/users/bob/secrets.yaml";
        let both = "secrets/safix/shared/alice,bob/secrets.yaml";
        assert_eq!(file_of(&placements, "alice", "own"), alice);
        assert_eq!(file_of(&placements, "alice", "own--production"), alice);
        assert_eq!(file_of(&placements, "alice", "held"), both);
        assert_eq!(file_of(&placements, "bob", "held"), both);
        assert_eq!(file_of(&placements, "alice", "each"), alice);
        assert_eq!(file_of(&placements, "bob", "each"), bob);
        assert!(placements.held_by("bob").unwrap().get("own").is_none());
    }

    #[test]
    fn audiences_name_exactly_the_people_a_file_serves() {
        let audiences: crate::model::Audiences = serde_json::from_value(
            projection(CUSTODY)
                .unwrap()
                .json(crate::nix::Attribute::Audiences),
        )
        .unwrap();
        let shared = audiences
            .for_file("secrets/safix/shared/alice,bob/secrets.yaml")
            .unwrap();
        assert_eq!(shared.audience, ["alice", "bob"]);
        assert_eq!(shared.recipients, [ALICE, BOB]);
        let own = audiences
            .for_file("secrets/safix/users/alice/secrets.yaml")
            .unwrap();
        assert_eq!(own.audience, ["alice"]);
        assert_eq!(own.recipients, [ALICE]);
    }

    #[test]
    fn rotation_reaches_only_the_profile_that_names_it() {
        let rotation: crate::model::RotationPolicies = serde_json::from_value(
            projection(CUSTODY)
                .unwrap()
                .json(crate::nix::Attribute::Rotation),
        )
        .unwrap();
        assert!(rotation.0.contains_key("monthly"));
        let placements = placements();
        let held = placements.held_by("alice").unwrap();
        let rotation = held
            .get("own--production")
            .unwrap()
            .rotation
            .as_ref()
            .unwrap();
        assert_eq!(rotation.policy, "monthly");
        assert_eq!(rotation.every_seconds, 2_592_000);
        assert!(held.get("own").unwrap().rotation.is_none());
    }

    /// Every attribute deserializes into the type the runtime reads it as.
    #[test]
    fn every_attribute_deserializes_into_its_model_type() {
        use crate::model::{
            Audiences, Bitwarden, Bridge, Contract, Delegation, GeneratorPlan, GovernedFiles,
            Keepassxc, OnePassword, Pass, Placements, Recipients, RotationPolicies, Subjects,
        };
        use crate::nix::Attribute;
        fn read<T: serde::de::DeserializeOwned>(value: Value, attribute: Attribute) {
            let read = serde_json::from_value::<T>(value);
            assert!(read.is_ok(), "{}: {:?}", attribute.as_str(), read.err());
        }
        let projection = projection(CUSTODY).unwrap();
        for attribute in Attribute::ALL {
            let value = projection.json(attribute);
            match attribute {
                Attribute::Placements => read::<Placements>(value, attribute),
                Attribute::Audiences => read::<Audiences>(value, attribute),
                Attribute::GovernedFiles => read::<GovernedFiles>(value, attribute),
                Attribute::Recipients => read::<Recipients>(value, attribute),
                Attribute::Delegation => read::<Delegation>(value, attribute),
                Attribute::GeneratorPlan => read::<GeneratorPlan>(value, attribute),
                Attribute::Bridge => read::<Bridge>(value, attribute),
                Attribute::Keepassxc => read::<Keepassxc>(value, attribute),
                Attribute::Pass => read::<Pass>(value, attribute),
                Attribute::Bitwarden => read::<Bitwarden>(value, attribute),
                Attribute::OnePassword => read::<OnePassword>(value, attribute),
                Attribute::Subjects => read::<Subjects>(value, attribute),
                Attribute::Rotation => read::<RotationPolicies>(value, attribute),
                Attribute::Contract => read::<Contract>(value, attribute),
                Attribute::RequireReason => read::<crate::access::Level>(value, attribute),
                Attribute::AgePlugins => read::<crate::recipient::Plugins>(value, attribute),
                Attribute::Signing => assert!(value.is_null()),
                Attribute::Stores => read::<crate::target_report::Stores>(value, attribute),
                Attribute::VaultDeclared => read::<bool>(value, attribute),
                Attribute::PolicyText | Attribute::NameRegex => read::<String>(value, attribute),
                Attribute::OnboardingHook
                | Attribute::EnrollHook
                | Attribute::VaultCreationRulesText => read::<Option<String>>(value, attribute),
            }
        }
    }
}
