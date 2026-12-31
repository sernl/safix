//! Subject references stay in file names; only the recipient list expands them.
use super::expand::Registry;
use super::names::is_name;
use super::resolve::{Refuse, recipients_of};
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Named<T> = BTreeMap<String, T>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fleet {
    pub machines: Named<Machine>,
    pub services: Named<Service>,
    pub groups: Named<Group>,
    pub organizations: Named<Organization>,
    pub silos: Named<Silo>,
    pub onboarding_hook: Option<String>,
    pub enroll_hook: Option<String>,
    pub extra_governed_files: Option<BTreeSet<String>>,
    pub vault: Option<Vault>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Machine {
    pub recipient: Option<String>,
    pub recipient_note: Option<String>,
    pub pending: bool,
    pub owner: Option<String>,
    pub tags: Vec<String>,
    pub(super) identity: super::machine::Identity,
    pub(super) installer: super::machine::Installer,
    pub(super) templates: Named<super::machine::Template>,
    pub(super) converted_secrets: Named<super::machine::Conversion>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Service {
    pub machines: Vec<String>,
    pub owner: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Group {
    pub members: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Organization {
    pub managers: Vec<String>,
    pub custody: Named<super::parse::Recovery>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Silo {
    pub groups: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Vault {
    pub naming_key: String,
    pub root: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Scope {
    pub add: Named<Override>,
    pub omit: Named<Override>,
    pub force: Named<Override>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Override {
    pub path: Option<String>,
    pub mode: Option<String>,
    pub rotation: Option<String>,
}

impl Fleet {
    pub fn overlay(&mut self, own: Self) {
        self.machines.extend(own.machines);
        self.services.extend(own.services);
        self.groups.extend(own.groups);
        self.organizations.extend(own.organizations);
        self.silos.extend(own.silos);
        if own.vault.is_some() {
            self.vault = own.vault;
        }
        if own.extra_governed_files.is_some() {
            self.extra_governed_files = own.extra_governed_files;
        }
        if own.enroll_hook.is_some() {
            self.enroll_hook = own.enroll_hook;
        }
        if own.onboarding_hook.is_some() {
            self.onboarding_hook = own.onboarding_hook;
        }
    }
    pub fn subjects(&self) -> Value {
        let machines: Named<_> = self
            .machines
            .iter()
            .map(|(n, m)| {
                let row = if m.pending {
                    json!({"owner":m.owner,"tags":m.tags,"pending":true})
                } else {
                    json!({"owner":m.owner,"tags":m.tags})
                };
                (n.clone(), row)
            })
            .collect();
        json!({"machines":machines,"groups":self.groups,"services":self.services})
    }
    pub fn element(&self, reference: &str) -> String {
        if let Some(machine) = reference.strip_prefix("ownerOf.") {
            format!("@~{machine}")
        } else if self.services.contains_key(reference) {
            format!("%{reference}")
        } else if self.groups.contains_key(reference) {
            format!("@{reference}")
        } else if self.organizations.contains_key(reference) {
            format!("={reference}")
        } else {
            reference.to_owned()
        }
    }
    pub fn expanded<'a>(&'a self, name: &'a str) -> BTreeSet<&'a str> {
        let mut visited = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        let mut pending = vec![name];
        while let Some(next) = pending.pop() {
            if !visited.insert(next) {
                continue;
            }
            if let Some(group) = self.groups.get(next) {
                pending.extend(group.members.iter().map(String::as_str));
            } else {
                leaves.insert(next);
            }
        }
        leaves
    }
    pub fn routes<'a>(&'a self, reference: &'a str) -> Vec<(&'a str, Option<&'a str>)> {
        if let Some(machine) = reference
            .strip_prefix("ownerOf.")
            .or_else(|| reference.strip_prefix("@~"))
        {
            return self
                .machines
                .get(machine)
                .and_then(|m| m.owner.as_deref())
                .map(|n| (n, None))
                .into_iter()
                .collect();
        }
        let mut routes = Vec::new();
        for subject in self.expanded(reference.trim_start_matches(['%', '@', '='])) {
            if let Some(service) = self.services.get(subject) {
                routes.extend(service.machines.iter().map(|m| (m.as_str(), Some(subject))));
            } else {
                routes.push((subject, None));
            }
        }
        routes
    }
    pub fn leaves<'a>(&'a self, reference: &'a str) -> BTreeSet<&'a str> {
        self.routes(reference)
            .into_iter()
            .map(|(leaf, _)| leaf)
            .collect()
    }
    pub fn custody(&self, organization: &str) -> impl Iterator<Item = String> {
        self.organizations
            .get(organization)
            .into_iter()
            .flat_map(|o| o.custody.values().map(|c| c.key.clone()))
    }
    pub fn keys(&self) -> impl Iterator<Item = (String, &str, bool)> {
        self.machines
            .iter()
            .filter_map(|(name, m)| {
                m.recipient
                    .as_deref()
                    .map(|k| (format!("[machines.{name}]"), k, true))
            })
            .chain(self.organizations.iter().flat_map(|(name, o)| {
                o.custody
                    .values()
                    .map(move |c| (format!("[organizations.{name}]"), c.key.as_str(), false))
            }))
    }
}
impl Registry {
    fn subjects(&self) -> impl Iterator<Item = &String> {
        self.users
            .keys()
            .chain(self.fleet.machines.keys())
            .chain(self.fleet.services.keys())
            .chain(self.fleet.groups.keys())
            .chain(self.fleet.organizations.keys())
    }
    pub fn delegation(&self) -> Value {
        let subjects: BTreeSet<_> = self.subjects().collect();
        let managers: BTreeMap<_, _> = self
            .fleet
            .organizations
            .iter()
            .map(|(n, o)| {
                let mut people = o.managers.clone();
                people.sort();
                (n, people)
            })
            .collect();
        let managed: BTreeMap<_, _> = self
            .users
            .iter()
            .filter_map(|(n, p)| p.managed_by.as_ref().map(|o| (n, o)))
            .collect();
        let mut groups = BTreeMap::new();
        for (name, group) in &self.fleet.groups {
            let organizations: BTreeSet<_> = self
                .fleet
                .silos
                .values()
                .filter(|s| s.groups.contains(name))
                .flat_map(|s| &s.groups)
                .flat_map(|g| self.fleet.leaves(g))
                .filter_map(|n| self.users.get(n)?.managed_by.as_ref())
                .collect();
            groups.insert(
                name,
                json!({"members":group.members,"organizations":organizations}),
            );
        }
        json!({"subjects":subjects,"groups":groups,"managedBy":managed,"managers":managers})
    }
    pub fn validate_subjects(&self, refuse: &Refuse<'_>) -> Result<()> {
        let f = &self.fleet;
        let mut names = BTreeSet::new();
        for name in self.subjects().chain(self.recovery_keys.keys()) {
            if !is_name(name) || !names.insert(name) {
                return Err(refuse.at(
                    "[users]",
                    format!("unsafe or repeated subject name '{name}'"),
                ));
            }
        }
        let owner =
            |name: &String| self.users.contains_key(name) || f.organizations.contains_key(name);
        for (n, m) in &f.machines {
            let at = format!("[machines.{n}]");
            if m.pending && m.recipient.is_some() {
                return Err(refuse.at(&at, "pending and recipient are mutually exclusive"));
            }
            if m.owner.as_ref().is_some_and(|n| !owner(n)) {
                return Err(refuse.at(&at, "owner must name a user or organization"));
            }
            if m.recipient_note
                .as_deref()
                .is_some_and(super::policy::leaves_a_comment)
            {
                return Err(refuse.at(&at, "unsafe recipient note"));
            }
            m.validate(refuse, &at)?;
        }
        for (n, s) in &f.services {
            if s.owner.as_ref().is_some_and(|n| !owner(n))
                || s.machines.iter().any(|m| !f.machines.contains_key(m))
            {
                return Err(refuse.at(format!("[services.{n}]"), "unknown machine or owner"));
            }
        }
        for (n, o) in &f.organizations {
            if o.managers.iter().any(|u| !self.users.contains_key(u))
                || o.custody.iter().any(|(a, c)| {
                    !is_name(a)
                        || c.note
                            .as_deref()
                            .is_some_and(super::policy::leaves_a_comment)
                })
            {
                return Err(refuse.at(
                    format!("[organizations.{n}]"),
                    "invalid manager, custody anchor or note",
                ));
            }
        }
        for (n, u) in &self.users {
            if u.managed_by
                .as_ref()
                .is_some_and(|o| !f.organizations.contains_key(o))
                || u.escrowed_to.iter().any(|o| f.custody(o).next().is_none())
            {
                return Err(refuse.at(
                    format!("[users.{n}]"),
                    "unknown manager or missing escrow custody",
                ));
            }
        }
        let mut open: BTreeSet<_> = f.groups.keys().collect();
        for (n, g) in &f.groups {
            if g.members.iter().any(|m| {
                !names.contains(m)
                    || f.organizations.contains_key(m)
                    || self.recovery_keys.contains_key(m)
            }) {
                return Err(refuse.at(
                    format!("[groups.{n}]"),
                    "unknown member or custody principal",
                ));
            }
        }
        while !open.is_empty() {
            let Some(&ready) = open.iter().find(|g| {
                f.groups
                    .get(**g)
                    .is_some_and(|group| group.members.iter().all(|m| !open.contains(m)))
            }) else {
                return Err(refuse.at("[groups]", "membership cycle"));
            };
            open.remove(ready);
        }
        let mut silo_groups = BTreeSet::new();
        for (n, s) in &f.silos {
            if s.groups
                .iter()
                .any(|g| !f.groups.contains_key(g) || !silo_groups.insert(g))
            {
                return Err(refuse.at(format!("[silos.{n}]"), "unknown or repeated silo group"));
            }
        }
        self.validate_grants(refuse)?;
        self.validate_silos(refuse)
    }
    fn validate_grants(&self, refuse: &Refuse<'_>) -> Result<()> {
        let f = &self.fleet;
        let mut claims = BTreeSet::new();
        for (owner, user) in &self.users {
            for (reference, granted) in &user.shared_with {
                let at = format!("[users.{owner}]");
                if !reference.starts_with("ownerOf.") && !self.subjects().any(|n| n == reference) {
                    return Err(refuse.at(
                        &at,
                        format!("shared_with names unknown subject '{reference}'"),
                    ));
                }
                let routes = f.routes(reference);
                if routes.iter().all(|(leaf, _)| *leaf == owner) {
                    return Err(refuse.at(&at, "shared_with reaches nobody beyond the holder"));
                }
                for (leaf, service) in routes {
                    if leaf == owner {
                        continue;
                    }
                    let admitted = self
                        .users
                        .get(leaf)
                        .is_some_and(|p| !recipients_of(p).is_empty())
                        || f.machines
                            .get(leaf)
                            .is_some_and(|m| m.pending || m.recipient.is_some())
                        || f.custody(leaf).next().is_some();
                    if !admitted {
                        return Err(refuse.at(&at, format!("'{leaf}' has no recipient")));
                    }
                    for name in granted {
                        if !claims.insert((leaf, service, name))
                            || self.own_entry(leaf, name).is_some()
                        {
                            return Err(refuse
                                .at(&at, format!("'{leaf}' receives '{name}' more than once")));
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn validate_silos(&self, refuse: &Refuse<'_>) -> Result<()> {
        for (n, s) in &self.fleet.silos {
            let mut keys = BTreeMap::new();
            let groups: Vec<_> = s.groups.iter().map(|g| self.fleet.leaves(g)).collect();
            for (owner, name) in self.owned() {
                let audience = self.audience_of(owner, name);
                let leaves: BTreeSet<_> =
                    audience.iter().flat_map(|a| self.fleet.leaves(a)).collect();
                let mut reached = groups
                    .iter()
                    .enumerate()
                    .filter(|(_, g)| !g.is_disjoint(&leaves));
                let Some((group, _)) = reached.next() else {
                    continue;
                };
                if reached.next().is_some()
                    || audience
                        .iter()
                        .filter(|k| self.recovery_keys.contains_key(*k))
                        .any(|key| {
                            keys.insert(key.clone(), group)
                                .is_some_and(|previous| previous != group)
                        })
                {
                    return Err(refuse.at(
                        format!("[silos.{n}]"),
                        format!("'{name}' or its recovery key spans silo groups"),
                    ));
                }
            }
        }
        Ok(())
    }
}
