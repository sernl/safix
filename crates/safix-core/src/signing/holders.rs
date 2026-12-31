//! Name who reads a file, for the person about to sign it.
use super::{BTreeMap, BTreeSet, Path, Result, Workspace, read};
use crate::age_audience;
use crate::ciphertext::Format;
use crate::digest::sha256;
use std::fmt::Write as _;

/// Declared recipients by key, with what kind of holder each one is.
pub(super) struct Holders(BTreeMap<String, String>);

impl Holders {
    pub fn declared(ws: &Workspace) -> Result<Self> {
        let recovery = &ws.governed_files()?.recovery_keys;
        let machines = &ws.subjects()?.machines;
        let people = &ws.placements()?.0;
        let policy = ws.policy_text()?;
        let anchors: BTreeMap<&str, &str> = policy
            .lines()
            .filter_map(|line| line.trim().strip_prefix("- &")?.split_once(' '))
            .map(|(anchor, key)| (key.trim_matches('"'), anchor))
            .collect();
        let mut holders = BTreeMap::<&str, (u8, String)>::new();
        for (name, keys) in &ws.recipients()?.0 {
            let shown = name.escape_debug();
            for (at, key) in keys.iter().enumerate() {
                let anchor = anchors.get(key.as_str());
                let last = at.saturating_add(1) == keys.len();
                // One key can be several subjects'. The most particular names it.
                let holder = if recovery.contains_key(name) {
                    (0, format!("recovery key {shown}"))
                } else if machines.contains_key(name) {
                    (1, format!("machine {shown}"))
                } else if !people.contains_key(name) {
                    (4, format!("{shown}"))
                } else if anchor.map_or(last, |a| *a == format!("{name}-safix")) {
                    (3, format!("person {shown}"))
                } else {
                    let which =
                        anchor.map_or_else(String::new, |a| format!(" {}", a.escape_debug()));
                    (2, format!("{shown}'s recovery key{which}"))
                };
                match holders.get(key.as_str()) {
                    Some(known) if known.0 <= holder.0 => {}
                    _ => {
                        holders.insert(key, holder);
                    }
                }
            }
        }
        Ok(Self(
            holders
                .into_iter()
                .map(|(key, (_, name))| (key.to_owned(), name))
                .collect(),
        ))
    }

    /// One holder and their key, such as `machine web (age1…)`.
    pub fn name(&self, key: &str) -> String {
        match self.0.get(key) {
            Some(name) => format!("{name} ({})", short(key)),
            None => format!("undeclared key ({})", short(key)),
        }
    }
}

/// A key short enough to compare. An SSH key is shown by the fingerprint
/// `ssh-keygen -l` prints, and a long age recipient by its ends.
pub(super) fn short(key: &str) -> String {
    let mut words = key.split_ascii_whitespace();
    if let (Some(kind), Some(blob)) = (words.next(), words.next())
        && kind.starts_with("ssh-")
        && let Some(bytes) = crate::base64::decode(blob)
    {
        return format!(
            "{} SHA256:{}",
            kind.escape_debug(),
            crate::base64::encode_unpadded(&sha256(&bytes))
        );
    }
    let ends = key
        .get(..16)
        .zip(key.len().checked_sub(12).and_then(|at| key.get(at..)));
    match ends {
        Some((first, last)) if key.len() > 80 => {
            format!("{}…{}", first.escape_debug(), last.escape_debug())
        }
        _ => key.escape_debug().to_string(),
    }
}

pub(super) struct Readers {
    pub shown: String,
    pub needs_record: bool,
}

/// Who can open the copy of `file` below `root`, compared with who is declared.
///
/// One line for each thing to notice, indented, and never a guess: raw age
/// does not name its recipients.
pub(super) fn readers(
    ws: &Workspace,
    root: &Path,
    file: &str,
    holders: &Holders,
) -> Result<Readers> {
    let mut shown = String::new();
    let Some(bytes) = read(root, file)? else {
        shown.push_str("  There is no encrypted file yet.\n");
        return Ok(Readers {
            shown,
            needs_record: false,
        });
    };
    let declared: BTreeSet<&str> = crate::fix::file_audience(ws.audiences()?, file)
        .into_iter()
        .flat_map(|audience| audience.recipients.iter().map(String::as_str))
        .collect();
    let list = |keys: &[&str]| {
        keys.iter()
            .map(|key| holders.name(key))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if Format::from_path(Path::new(file))? == Format::Age {
        let keys: Vec<_> = declared.iter().map(|key| (*key).to_owned()).collect();
        let recorded = match age_audience::record_for(ws.placements()?, file) {
            Some(record) => read(root, record)?
                .as_deref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(age_audience::recorded)
                .is_some_and(|(audience, cipher)| {
                    audience == age_audience::audience_digest(&keys)
                        && cipher == age_audience::ciphertext_digest(&bytes)
                }),
            None => false,
        };
        let _ = writeln!(
            shown,
            "  Declared readers: {}",
            list(&declared.iter().copied().collect::<Vec<_>>())
        );
        shown.push_str(if recorded {
            "  The file's record says that it is encrypted to exactly these. Raw age cannot confirm it.\n"
        } else {
            "  WARNING: raw age does not show its recipients, and no current record says that these are the ones.\n"
        });
        return Ok(Readers {
            shown,
            needs_record: !recorded,
        });
    }
    let Some(Ok(actual)) = std::str::from_utf8(&bytes)
        .ok()
        .map(crate::sops::document::recipients_of)
    else {
        shown.push_str("  WARNING: its recipients cannot be read.\n");
        return Ok(Readers {
            shown,
            needs_record: false,
        });
    };
    let actual: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    let _ = writeln!(
        shown,
        "  Readers: {}",
        list(&actual.iter().copied().collect::<Vec<_>>())
    );
    let undeclared: Vec<_> = actual.difference(&declared).copied().collect();
    if !undeclared.is_empty() {
        let _ = writeln!(
            shown,
            "  WARNING: can read it, but the declarations do not say so: {}",
            list(&undeclared)
        );
    }
    let missing: Vec<_> = declared.difference(&actual).copied().collect();
    if !missing.is_empty() {
        let _ = writeln!(
            shown,
            "  Declared, but cannot read it until safix fix: {}",
            list(&missing)
        );
    }
    Ok(Readers {
        shown,
        needs_record: false,
    })
}

/// What signing would change about who reads a set of files.
#[derive(Default)]
pub(super) struct Access {
    gains: BTreeMap<String, BTreeSet<String>>,
    losses: BTreeMap<String, BTreeSet<String>>,
    /// Raw age files, whose earlier readers nothing shows.
    hidden: BTreeSet<String>,
}

impl Access {
    pub fn gain(&mut self, file: &str, keys: &[String], hidden: bool) {
        if hidden {
            self.hidden.insert(file.to_owned());
        }
        for key in keys {
            let files = self.gains.entry(key.clone()).or_default();
            files.insert(file.to_owned());
        }
    }

    pub fn lose(&mut self, file: &str, keys: &[String]) {
        for key in keys {
            let files = self.losses.entry(key.clone()).or_default();
            files.insert(file.to_owned());
        }
    }

    pub fn grants(&self) -> bool {
        !self.gains.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.gains.is_empty() && self.losses.is_empty()
    }

    /// Holders with the same files share one list, so fifty files that change
    /// alike are read once.
    pub fn show(&self, holders: &Holders) -> String {
        let mut shown = String::new();
        let gains = if self.hidden.is_empty() {
            "Who gains access:"
        } else {
            "Who gains access or will still have access to raw age files:"
        };
        for (heading, changes) in [
            (gains, &self.gains),
            ("Who loses access from now on:", &self.losses),
        ] {
            if changes.is_empty() {
                continue;
            }
            let mut groups = BTreeMap::<&BTreeSet<String>, Vec<String>>::new();
            for (key, files) in changes {
                groups.entry(files).or_default().push(holders.name(key));
            }
            let _ = writeln!(shown, "{heading}");
            for (files, names) in groups {
                for name in names {
                    let _ = writeln!(shown, "  {name}");
                }
                let _ = writeln!(
                    shown,
                    "    {} file{}:",
                    files.len(),
                    if files.len() == 1 { "" } else { "s" }
                );
                for file in files {
                    let _ = writeln!(
                        shown,
                        "      {}{}",
                        file.escape_debug(),
                        if self.hidden.contains(file) {
                            " (raw age does not show who could read it before)"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        shown
    }
}

/// The entries `file` stores, marking the undeclared, or `None` where the
/// document does not name them.
pub(super) fn stored(
    ws: &Workspace,
    file: &str,
    bytes: Option<&[u8]>,
) -> Result<Option<BTreeSet<String>>> {
    let Some(bytes) = bytes else {
        return Ok(Some(BTreeSet::new()));
    };
    if Format::from_path(Path::new(file))? != Format::Yaml {
        return Ok(None);
    }
    let Some(Ok(keys)) = std::str::from_utf8(bytes)
        .ok()
        .map(crate::sops::document::keys_of)
    else {
        return Ok(None);
    };
    let mut names: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (user, entries) in &ws.placements()?.0 {
        for (name, placement) in entries.iter().filter(|(_, p)| p.file == file) {
            names
                .entry(&placement.key)
                .or_default()
                .insert(format!("{user}/{name}"));
        }
    }
    Ok(Some(
        keys.iter()
            .filter(|(_, state)| !state.empty)
            .flat_map(|(key, _)| match names.get(key.as_str()) {
                Some(entries) => entries.iter().cloned().collect::<Vec<_>>(),
                None => vec![format!("{} (not declared)", key.escape_debug())],
            })
            .collect(),
    ))
}
