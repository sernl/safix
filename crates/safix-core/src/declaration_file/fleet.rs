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
    pub deploy_to: Option<String>,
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
                let mut row = serde_json::Map::from_iter([
                    ("owner".to_owned(), json!(m.owner)),
                    ("tags".to_owned(), json!(m.tags)),
                ]);
                if m.pending {
                    row.insert("pending".to_owned(), Value::Bool(true));
                }
                if let Some(address) = &m.deploy_to {
                    row.insert("deployTo".to_owned(), json!(address));
                }
                if let Some(name) = &m.installer.initrd_identity {
                    row.insert("initrdIdentity".to_owned(), json!(name));
                }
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
    pub(super) fn boot_recipient(&self, name: &str) -> Option<&str> {
        self.users
            .get(name)
            .and_then(|p| p.recipient.as_deref())
            .or_else(|| self.fleet.machines.get(name)?.recipient.as_deref())
    }

    fn validate_boot_identities(&self, refuse: &Refuse<'_>) -> Result<()> {
        let mut used = BTreeSet::new();
        for (machine, host) in &self.fleet.machines {
            let Some(name) = &host.installer.initrd_identity else {
                continue;
            };
            let key = self.boot_recipient(name);
            if name == machine
                || key == host.recipient.as_deref()
                || !key.is_some_and(|k| k.starts_with("age1"))
                || !used.insert(key)
            {
                return Err(refuse.at(
                    format!("[machines.{machine}.installer]"),
                    "initrd_identity must name a separate subject with a dedicated age recipient",
                ));
            }
        }
        Ok(())
    }

    pub fn validate_subjects(&self, refuse: &Refuse<'_>) -> Result<()> {
        self.validate_boot_identities(refuse)?;
        let f = &self.fleet;
        let mut names = BTreeMap::new();
        let subjects = self
            .users
            .keys()
            .map(|n| (n, "users"))
            .chain(f.machines.keys().map(|n| (n, "machines")))
            .chain(f.services.keys().map(|n| (n, "services")))
            .chain(f.groups.keys().map(|n| (n, "groups")))
            .chain(f.organizations.keys().map(|n| (n, "organizations")))
            .chain(self.recovery_keys.keys().map(|n| (n, "recovery_keys")));
        for (name, table) in subjects {
            if !is_name(name) {
                return Err(refuse.at(
                    format!("[{table}]"),
                    format!("unsafe subject name '{name}'"),
                ));
            }
            if let Some(other) = names.insert(name, table) {
                return Err(refuse.at(
                    format!("[{table}.{name}]"),
                    format!("also declared in [{other}.{name}]"),
                ));
            }
        }
        let owner =
            |name: &String| self.users.contains_key(name) || f.organizations.contains_key(name);
        for (n, m) in &f.machines {
            let at = format!("[machines.{n}]");
            if m.deploy_to
                .as_deref()
                .is_some_and(|address| !crate::host::valid_address(address))
            {
                return Err(refuse.at(&at, "deploy_to must be an SSH host or user@host"));
            }
            if m.pending && m.recipient.is_some() {
                return Err(refuse.at(&at, "pending and recipient are mutually exclusive"));
            }
            if let Some(name) = m.owner.as_ref().filter(|name| !owner(name)) {
                return Err(refuse.at(&at, format!("unknown owner '{name}'")));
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
            let at = format!("[services.{n}]");
            if let Some(name) = s.owner.as_ref().filter(|u| !owner(u)) {
                return Err(refuse.at(&at, format!("unknown owner '{name}'")));
            }
            if let Some(m) = s.machines.iter().find(|m| !f.machines.contains_key(*m)) {
                return Err(refuse.at(&at, format!("unknown machine '{m}'")));
            }
        }
        self.validate_organizations(refuse)?;
        self.validate_groups(refuse, &names)?;
        self.validate_grants(refuse)?;
        self.validate_silos(refuse)
    }

    fn validate_organizations(&self, refuse: &Refuse<'_>) -> Result<()> {
        let f = &self.fleet;
        for (n, o) in &f.organizations {
            let at = format!("[organizations.{n}]");
            if let Some(m) = o.managers.iter().find(|m| !self.users.contains_key(*m)) {
                return Err(refuse.at(&at, format!("unknown manager '{m}'")));
            }
            for (a, c) in &o.custody {
                if !is_name(a) {
                    return Err(refuse.at(&at, format!("unsafe custody anchor '{a}'")));
                }
                if c.note
                    .as_deref()
                    .is_some_and(super::policy::leaves_a_comment)
                {
                    return Err(refuse.at(&at, format!("unsafe note for custody anchor '{a}'")));
                }
            }
        }
        for (n, u) in &self.users {
            let at = format!("[users.{n}]");
            if let Some(o) = u
                .managed_by
                .as_ref()
                .filter(|o| !f.organizations.contains_key(*o))
            {
                return Err(refuse.at(&at, format!("managed_by names unknown organization '{o}'")));
            }
            for o in &u.escrowed_to {
                let Some(org) = f.organizations.get(o) else {
                    return Err(
                        refuse.at(&at, format!("escrowed_to names unknown organization '{o}'"))
                    );
                };
                if org.custody.is_empty() {
                    return Err(refuse.at(
                        &at,
                        format!("escrowed_to names '{o}', which has no custody keys"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_groups(&self, refuse: &Refuse<'_>, names: &BTreeMap<&String, &str>) -> Result<()> {
        let f = &self.fleet;
        let mut open: BTreeSet<_> = f.groups.keys().collect();
        for (n, g) in &f.groups {
            for m in &g.members {
                let at = || format!("[groups.{n}]");
                match names.get(m).copied() {
                    None => return Err(refuse.at(at(), format!("unknown member '{m}'"))),
                    Some(table @ ("organizations" | "recovery_keys")) => {
                        return Err(
                            refuse.at(at(), format!("[{table}.{m}] cannot be a group member"))
                        );
                    }
                    _ => (),
                }
            }
        }
        while !open.is_empty() {
            let Some(&ready) = open.iter().find(|g| {
                f.groups
                    .get(**g)
                    .is_some_and(|group| group.members.iter().all(|m| !open.contains(m)))
            }) else {
                let mut cycle = Vec::new();
                let mut next = open.first().copied();
                while let Some(name) = next {
                    if let Some(start) = cycle.iter().position(|n| *n == name.as_str()) {
                        cycle.drain(..start);
                        cycle.push(name.as_str());
                        break;
                    }
                    cycle.push(name.as_str());
                    next = f
                        .groups
                        .get(name)
                        .and_then(|g| g.members.iter().find(|m| open.contains(m)));
                }
                return Err(refuse.at(
                    "[groups]",
                    format!("membership cycle: {}", cycle.join(" -> ")),
                ));
            };
            open.remove(ready);
        }
        let mut silo_groups = BTreeMap::new();
        for (n, s) in &f.silos {
            for g in &s.groups {
                if !f.groups.contains_key(g) {
                    return Err(refuse.at(format!("[silos.{n}]"), format!("unknown group '{g}'")));
                }
                if let Some(previous) = silo_groups.insert(g, n) {
                    return Err(refuse.at(
                        format!("[silos.{n}]"),
                        format!("group '{g}' already belongs to [silos.{previous}]"),
                    ));
                }
            }
        }
        Ok(())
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
                    return Err(refuse.at(
                        &at,
                        format!("shared_with '{reference}' reaches nobody beyond the holder"),
                    ));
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
            let groups: Vec<_> = s.groups.iter().map(|g| (g, self.fleet.leaves(g))).collect();
            for (owner, name) in self.owned() {
                let audience = self.audience_of(owner, name);
                let leaves: BTreeSet<_> =
                    audience.iter().flat_map(|a| self.fleet.leaves(a)).collect();
                let mut reached = groups.iter().filter_map(|(group, members)| {
                    members
                        .intersection(&leaves)
                        .next()
                        .map(|leaf| (*group, *leaf))
                });
                let Some((group, subject)) = reached.next() else {
                    continue;
                };
                if let Some((other, second)) = reached.next() {
                    return Err(refuse.at(format!("[silos.{n}]"), format!("'{owner}/{name}' reaches '{subject}' in '{group}' and '{second}' in '{other}'")));
                }
                for key in audience
                    .iter()
                    .filter(|k| self.recovery_keys.contains_key(*k))
                {
                    if let Some((previous, leaf, held, entry)) =
                        keys.insert(key.clone(), (group, subject.to_owned(), owner, name))
                        && previous != group
                    {
                        return Err(refuse.at(format!("[silos.{n}]"), format!("recovery key '{key}' reaches '{leaf}' in '{previous}' via '{held}/{entry}' and '{subject}' in '{group}' via '{owner}/{name}'")));
                    }
                }
            }
        }
        Ok(())
    }
}
