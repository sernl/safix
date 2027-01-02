//! A selection is not a signed bundle. Each statement authenticates its own path;
//! the private index pins accepted documents, including those dormant on rollback.
use super::{Bundle, Host, Result, State, invalid, versions, write_checked};
use crate::digest::sha256_hex;
use crate::host::{
    bundle::{self, Documents},
    proof::{Lineage, Trust},
};
use crate::install::{ManifestSecret, Phase};
use crate::signing::{Signers, verify_file};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::DirBuilderExt as _,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authority {
    signers: Signers,
    roster_history: BTreeSet<String>,
    plan_history: BTreeSet<String>,
    pub(super) access: BTreeMap<String, Vec<ManifestSecret>>,
}

impl Authority {
    pub(super) fn new(bundle: &Bundle) -> Result<Self> {
        let verified = bundle.verified.as_ref().ok_or_else(invalid)?;
        let mut access = BTreeMap::<_, Vec<_>>::new();
        for (index, entry) in bundle.manifest.secrets.iter().enumerate() {
            access
                .entry(bundle.key(index)?.to_owned())
                .or_default()
                .push(entry.clone());
        }
        Ok(Self {
            signers: verified.roster.signers.clone(),
            roster_history: verified.chain.clone(),
            plan_history: bundle
                .proof()
                .ok_or_else(invalid)?
                .plan_ancestors(&verified.versions.plan)?,
            access,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub(super) digest: String,
    pub(super) uses: Vec<ManifestSecret>,
    statement: String,
    history: BTreeMap<String, String>,
}

impl Document {
    fn accepts(&self, hash: &str) -> bool {
        sha256_hex(self.statement.as_bytes()) == hash || self.history.contains_key(hash)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    version: u32,
    pub(super) sources: BTreeMap<String, Document>,
    pub(super) lineage: Lineage,
    files: BTreeSet<String>,
    #[serde(skip)]
    pub(super) documents: Documents,
}

impl Selection {
    pub(super) fn from_bundle(bundle: &Bundle) -> Result<Self> {
        let proof = bundle.proof().ok_or_else(invalid)?;
        let mut sources = BTreeMap::new();
        for (key, tip) in &versions(bundle)?.statements {
            let (statement, history) = proof.document_history(key, tip)?;
            sources.insert(
                key.clone(),
                Document {
                    digest: String::new(),
                    uses: vec![],
                    statement,
                    history,
                },
            );
        }
        for (i, entry) in bundle.manifest.secrets.iter().enumerate() {
            let source = sources.get_mut(bundle.key(i)?).ok_or_else(invalid)?;
            if source.uses.is_empty() {
                entry
                    .sops_file
                    .to_str()
                    .ok_or_else(invalid)?
                    .clone_into(&mut source.digest);
            }
            source.uses.push(entry.clone());
        }
        Ok(Self {
            version: 1,
            sources,
            lineage: Lineage::of(bundle)?.ok_or_else(invalid)?,
            files: bundle.documents.keys().cloned().collect(),
            documents: bundle.documents.clone(),
        })
    }

    fn retain_sources(&mut self) {
        self.files = self
            .sources
            .values()
            .filter(|source| self.documents.contains_key(&source.digest))
            .map(|source| source.digest.clone())
            .collect();
        self.documents.retain(|hash, _| self.files.contains(hash));
    }

    pub(super) fn load(directory: &Path, pin: &str) -> Result<Self> {
        let bytes = bundle::read_file(&directory.join("selection.json"))?;
        if sha256_hex(&bytes) != pin {
            return Err(invalid());
        }
        let mut selected: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if selected.version != 1 {
            return Err(invalid());
        }
        for hash in &selected.files {
            let bytes = bundle::read_file(&directory.join(hash))?;
            if sha256_hex(&bytes) != *hash {
                return Err(invalid());
            }
            selected.documents.insert(hash.clone(), bytes.into());
        }
        Ok(selected)
    }

    pub(super) fn stage(&self, state: &mut State, host: &Host<'_>) -> io::Result<()> {
        let metadata = serde_json::to_vec_pretty(self)?;
        let pin = sha256_hex(&metadata);
        if state.selected == pin {
            return Ok(());
        }
        state.selected = pin;
        state.slot ^= 1;
        let directory = state.directory(host);
        if directory.try_exists()? {
            fs::remove_dir_all(&directory)?;
        }
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        write_checked(&directory.join("selection.json"), &metadata, 0o600)?;
        for (hash, bytes) in &self.documents {
            write_checked(&directory.join(hash), bytes, 0o600)?;
        }
        fs::File::open(directory)?.sync_all()?;
        fs::File::open(&host.root)?.sync_all()
    }
}

impl State {
    fn advance_policy(&mut self, base: &Bundle) -> Result<()> {
        let next = versions(base)?;
        let authority = Authority::new(base)?;
        if authority.roster_history.contains(&self.trust.roster) {
            self.trust.roster.clone_from(&next.roster);
            self.authority.roster_history = authority.roster_history;
            self.authority.signers = authority.signers;
            if authority.plan_history.contains(&self.trust.plan) {
                self.notice.stale_configuration |= self.trust.plan != next.plan;
                self.trust.plan.clone_from(&next.plan);
                self.authority.plan_history = authority.plan_history;
                self.authority.access = authority.access;
            }
        }
        Ok(())
    }

    pub(super) fn merge(&mut self, base: &Bundle, held: Option<Selection>) -> Result<Selection> {
        self.advance_policy(base)?;
        let mut next = Selection::from_bundle(base)?;
        let mut sources = if let Some(mut previous) = held {
            previous
                .sources
                .retain(|key, _| self.authority.access.contains_key(key));
            next.documents.append(&mut previous.documents);
            previous.sources
        } else {
            BTreeMap::new()
        };
        let proof = base.proof().ok_or_else(invalid)?;
        let mut ancestors = self.authority.plan_history.clone();
        ancestors.extend(self.authority.roster_history.iter().cloned());
        let mut statements = BTreeMap::new();
        for (key, candidate) in next.sources {
            let new = sha256_hex(candidate.statement.as_bytes());
            let chosen = if let Some(old) = sources.get(&key)
                && !candidate.accepts(&sha256_hex(old.statement.as_bytes()))
            {
                if !old.accepts(&new) {
                    continue;
                }
                old
            } else {
                &candidate
            };
            if self
                .trust
                .statements
                .get(&key)
                .is_some_and(|tip| !chosen.accepts(tip))
            {
                continue;
            }
            let directory = proof.directory(&key)?;
            let signature = if let Some(bytes) = next.documents.get(&chosen.digest) {
                verify_file(
                    chosen.statement.as_bytes(),
                    &self.trust.repository,
                    &self.authority.signers,
                    &key,
                    bytes,
                    directory,
                )
            } else if chosen.uses.iter().all(|e| e.needed_for != Phase::Services) {
                crate::signing::Statement::verify(
                    chosen.statement.as_bytes(),
                    &self.trust.repository,
                    &self.authority.signers,
                    &key,
                    directory,
                )
            } else {
                continue;
            };
            if signature.is_err() {
                continue;
            }
            let hash = sha256_hex(chosen.statement.as_bytes());
            self.trust.statements.insert(key.clone(), hash.clone());
            ancestors.extend(chosen.history.keys().cloned());
            ancestors.insert(hash.clone());
            if hash == new {
                sources.insert(key.clone(), candidate);
            }
            statements.insert(key, hash);
        }
        next.sources = sources;
        next.retain_sources();
        next.lineage = Lineage {
            tip: Trust {
                repository: self.trust.repository.clone(),
                roster: self.trust.roster.clone(),
                plan: self.trust.plan.clone(),
                statements,
            },
            ancestors,
        };
        Ok(next)
    }
}
