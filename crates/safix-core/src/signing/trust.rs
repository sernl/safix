//! The only mutable trust anchor is in the clone's Git directory.

use super::{
    BTreeMap, BTreeSet, Deserialize, Result, Roster, Serialize, Signers, Workspace, fail,
    fingerprint, read, sha256_hex,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub(super) const CURRENT: &str = ".safix/roster";
const LOCAL: &str = "safix-trust";

pub(super) fn archive(digest: &str) -> String {
    format!(".safix/rosters/{digest}")
}

pub(super) fn git(ws: &Workspace, root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = ws
        .git()
        .command(root)
        .args(["--literal-pathspecs", "--no-replace-objects"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| fail("Cannot run git. Check the Git installation."))?;
    if !output.status.success() {
        return Err(fail(
            "Could not read Git history. Check that the clone has a HEAD and complete objects.",
        ));
    }
    Ok(output.stdout)
}

fn text(ws: &Workspace, root: &Path, args: &[&str]) -> Result<String> {
    String::from_utf8(git(ws, root, args)?)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| fail("Git returned a non-UTF-8 branch or path. Rename it before signing."))
}
fn directory(ws: &Workspace) -> Result<PathBuf> {
    let dir = ws.root().join(".git");
    if dir.is_dir() {
        return Ok(dir);
    }
    Ok(PathBuf::from(text(
        ws,
        ws.root(),
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?))
}

// The record is replaced by rename, so lock a stable neighbour, not its inode.
pub(super) fn lock(ws: &Workspace) -> Result<fs::File> {
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory(ws)?.join("safix-trust.lock"))
        .map_err(|_| fail("Cannot open the trust lock. Check Git directory permissions."))?;
    file.lock()
        .map_err(|_| fail("Cannot lock the clone's trust record. Check the Git directory."))?;
    Ok(file)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Trust {
    pub repository: String,
    pub roster: String,
    pub serial: u64,
    pub branches: BTreeMap<String, BTreeMap<String, u64>>,
    pub trusted: Option<Roster>,
    #[serde(default)]
    tips: BTreeMap<String, String>,
    #[serde(default)]
    lineage: BTreeSet<String>,
    #[serde(default)]
    active: String,
    #[serde(default)]
    pub verified: BTreeSet<String>,
    #[serde(default)]
    pub checked: BTreeMap<String, String>,
}

impl Trust {
    pub fn load(ws: &Workspace) -> Result<Option<Self>> {
        read(&directory(ws)?, LOCAL)?
            .map(|data| {
                serde_json::from_slice(&data).map_err(|_| {
                    fail("The clone's trust record is damaged. Compare fingerprints with safix trust before replacing it.")
                })
            })
            .transpose()
    }
    pub fn forget(ws: &Workspace) -> Result<()> {
        fs::remove_file(directory(ws)?.join(LOCAL)).map_err(|_| {
            fail("Cannot remove the trust record. Check the Git directory and its permissions.")
        })
    }
    pub fn save(&self, ws: &Workspace) -> Result<()> {
        let dir = directory(ws)?;
        let tmp = dir.join(format!("safix-trust-{}", super::repository_id()?));
        fs::write(&tmp, super::canonical(self)?)
            .and_then(|()| fs::rename(&tmp, dir.join(LOCAL)))
            .map_err(|_| fail("Cannot save the trust record. Check Git directory permissions."))
    }
    pub fn accept(
        &mut self,
        ws: &Workspace,
        bytes: &[u8],
        pins: Option<&BTreeSet<String>>,
        allow: bool,
    ) -> Result<Roster> {
        let name = branch(ws, ws.root())?;
        let digest = sha256_hex(bytes);
        if pins.is_none()
            && self.roster == digest
            && self.tips.get(&name) == Some(&digest)
            && self.active == digest
        {
            return Roster::parse(bytes);
        }
        let chain = Chain::load(ws, bytes, pins)?;
        let tip = chain.tip;
        let prior = self.tips.get(&name);
        let mut remember = true;
        if let Some(newest) = &self.trusted {
            if newest.repository != tip.repository {
                return Err(fail(
                    "This roster names another repository. Compare fingerprints with safix trust.",
                ));
            }
            if !chain.records.contains_key(&self.roster) {
                self.check_fork(&chain.records, newest)?;
            }
            if prior.is_some_and(|hash| !chain.records.contains_key(hash))
                || (prior.is_none() && tip.serial < self.serial)
            {
                if !allow || !self.lineage.contains(&digest) {
                    return Err(fail(format!(
                        "Untrusted or older roster on {name}. Restore this branch's roster or use --allow-older for a known ancestor."
                    )));
                }
                eprintln!(
                    "safix: --allow-older: roster {} on {name} may restore removed signers.",
                    tip.serial
                );
                remember = false;
            }
        }
        if self.active != digest {
            self.verified.clear();
            self.checked.clear();
            self.active.clone_from(&digest);
        }
        if remember {
            self.tips.insert(name, digest.clone());
            if tip.serial > self.serial {
                self.repository.clone_from(&tip.repository);
                self.serial = tip.serial;
                self.trusted = Some(tip.clone());
                self.roster = digest;
                self.lineage = chain.records.into_keys().collect();
            }
        }
        Ok(tip)
    }

    fn check_fork(&self, records: &BTreeMap<String, Roster>, newest: &Roster) -> Result<()> {
        if !records.keys().any(|hash| self.lineage.contains(hash)) {
            return Err(fail(
                "No shared trusted roster. Restore the roster history or compare fingerprints with safix trust.",
            ));
        }
        for (hash, record) in records {
            if self.lineage.contains(hash) {
                continue;
            }
            for parent in &record.parents {
                let prior = records.get(parent).ok_or_else(super::malformed)?;
                if super::permitted(&newest.signers, &record.signer, None)?
                    != super::permitted(&prior.signers, &record.signer, None)?
                {
                    return Err(fail(
                        "A parallel roster was signed by a replaced key. Merge from the trusted branch.",
                    ));
                }
            }
        }
        Ok(())
    }
    pub fn observe(
        &mut self,
        branch: &str,
        path: &str,
        serial: u64,
        reachable: u64,
        allow: bool,
    ) -> Result<()> {
        let current = self.branches.get(branch);
        let local = current
            .and_then(|b| b.get(path))
            .copied()
            .unwrap_or_default();
        let highest = local.max(reachable);
        if highest > serial {
            let message = format!(
                "{path}: a newer version was seen on {branch} (serial {highest}, found {serial})."
            );
            if !allow {
                return Err(fail(format!(
                    "{message} Restore it or use --allow-older for a deliberate rollback."
                )));
            }
            eprintln!("safix: --allow-older: {message}");
        } else if local == 0
            && self
                .branches
                .values()
                .any(|b| b.get(path).is_some_and(|n| *n > serial))
        {
            eprintln!("safix: {path} on {branch} is older than a version seen on another branch.");
        }
        self.branches
            .entry(branch.to_owned())
            .or_default()
            .insert(path.to_owned(), serial.max(highest));
        Ok(())
    }
}

pub(super) fn head(ws: &Workspace, root: &Path) -> Result<String> {
    text(ws, root, &["rev-parse", "--verify", "HEAD"])
}

pub(super) fn branch(ws: &Workspace, root: &Path) -> Result<String> {
    let name = text(ws, root, &["branch", "--show-current"])?;
    if !name.is_empty() {
        return Ok(name);
    }
    let default = text(
        ws,
        root,
        &[
            "for-each-ref",
            "--format=%(symref)",
            "refs/remotes/origin/HEAD",
        ],
    )?;
    Ok(default
        .strip_prefix("refs/remotes/origin/")
        .unwrap_or("main")
        .to_owned())
}

pub(super) fn shallow(ws: &Workspace, root: &Path) -> Result<bool> {
    let shallow = text(ws, root, &["rev-parse", "--is-shallow-repository"])? == "true";
    if shallow {
        eprintln!(
            "safix: shallow clone: cannot check complete history for older signed files. Fetch full history before relying on replay protection."
        );
    }
    Ok(shallow)
}

pub(super) fn history(
    ws: &Workspace,
    root: &Path,
    statement: &str,
    paths: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let mut args = vec![
        "log",
        "--full-history",
        "--format=%H",
        "HEAD",
        "--",
        statement,
    ];
    args.extend(paths.iter().map(String::as_str));
    let output = text(ws, root, &args)?;
    Ok(output.lines().map(str::to_owned).collect())
}

pub(super) fn fingerprints(signers: &Signers) -> Result<BTreeSet<String>> {
    signers.values().map(|s| fingerprint(&s.key)).collect()
}

pub(super) fn ci() -> Result<Option<BTreeSet<String>>> {
    let Some(value) = std::env::var_os("SAFIX_TRUSTED_SIGNERS") else {
        return Ok(None);
    };
    let list: BTreeSet<_> = value
        .to_string_lossy()
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if list.is_empty() || !list.iter().all(|s| s.starts_with("SHA256:")) {
        return Err(fail(
            "Set SAFIX_TRUSTED_SIGNERS to the trusted SSH SHA256 fingerprints.",
        ));
    }
    Ok(Some(list))
}

pub(super) fn current(ws: &Workspace) -> Result<Vec<u8>> {
    read(ws.root(), CURRENT)?.ok_or_else(|| {
        fail("Missing .safix/roster. Restore it or start signing with safix sign --adopt.")
    })
}

pub(crate) struct Chain {
    pub(crate) tip: Roster,
    pub(crate) records: BTreeMap<String, Roster>,
}

impl Chain {
    pub(super) fn load(
        ws: &Workspace,
        bytes: &[u8],
        pins: Option<&BTreeSet<String>>,
    ) -> Result<Self> {
        Self::verify(bytes, pins, |hash| {
            read(ws.root(), &archive(hash))?.ok_or_else(|| {
                fail("A previous roster is missing. Restore .safix/rosters from history.")
            })
        })
    }

    pub(crate) fn verify(
        bytes: &[u8],
        pins: Option<&BTreeSet<String>>,
        mut fetch: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let tip = Roster::parse(bytes)?;
        let mut archive = BTreeMap::new();
        let mut pending = vec![(sha256_hex(bytes), tip.clone())];
        let mut chain = BTreeMap::new();
        while let Some((hash, record)) = pending.pop() {
            if chain.contains_key(&hash) {
                continue;
            }
            for parent in &record.parents {
                if !archive.contains_key(parent) {
                    archive.insert(parent.clone(), fetch(parent)?);
                }
                let data = archive.get(parent).ok_or_else(super::malformed)?;
                let previous = Roster::parse(data)?;
                if sha256_hex(data) != *parent
                    || previous.repository != tip.repository
                    || previous.serial >= record.serial
                {
                    return Err(super::malformed());
                }
                pending.push((parent.clone(), previous));
            }
            chain.insert(hash, record);
        }
        let mut pinned = false;
        for (hash, record) in &chain {
            let raw = archive.get(hash).map_or(bytes, Vec::as_slice);
            let mut highest = 0;
            if record.parents.is_empty() {
                Roster::verify(raw, &record.signers)?;
            }
            for parent in &record.parents {
                let previous = chain.get(parent).ok_or_else(super::malformed)?;
                highest = highest.max(previous.serial);
                Roster::verify(raw, &previous.signers)?;
            }
            if highest.checked_add(1) != Some(record.serial) {
                return Err(super::malformed());
            }
            if let Some(expected) = pins
                && fingerprints(&record.signers)? == *expected
                && Roster::verify(raw, &record.signers).is_ok()
            {
                pinned = true;
            }
        }
        if pins.is_some() && !pinned {
            return Err(fail(
                "No signed roster matches SAFIX_TRUSTED_SIGNERS. Compare the trusted fingerprints.",
            ));
        }
        Ok(Self {
            tip,
            records: chain,
        })
    }
}
