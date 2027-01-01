//! Only the installed layout and Git's inputs are available during a merge.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::document::{Entries, Layout, recipients};
use super::repository::{Repo, Scratch};
use super::{Result, Side, compare, fail, groups, layouts};
use crate::Workspace;
use crate::ciphertext::{Format, Identities};
use crate::git::Git;
use crate::workspace::beneath;

const DRIVER: &str = "safix merge --driver %O %A %B %P";
const CONFIG: &str = "merge.safix.driver";
const LAYOUT: &str = "merge.safix.layout";

/// Install a clone-local driver and literal patterns for declared files.
///
/// # Errors
/// Refuses unsafe patterns, unreadable declarations and failed writes.
pub fn setup(workspace: &Workspace) -> Result<()> {
    let repo = Repo::vault(workspace);
    let placements = workspace.placements().map_err(|_| super::declarations())?;
    let mut layout = layouts(placements)?;
    let attributes = beneath(repo.root, ".gitattributes", false)?;
    if repo.conflicts()?.contains_key(".gitattributes") {
        return Err(fail(
            "Resolve .gitattributes before installing the merge driver.",
        ));
    }
    let mut text = match fs::read_to_string(&attributes) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(fail("Cannot read .gitattributes.")),
    };
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for path in layout.keys() {
        beneath(repo.root, path, false)?;
        if path.contains(['\n', '\r']) {
            return Err(fail("Unsupported newline in a storage path."));
        }
        let mut pattern = String::from("\"/");
        for c in path.chars() {
            match c {
                '*' | '?' | '[' | ']' => pattern.push_str("\\\\"),
                '"' => pattern.push('\\'),
                '\\' => pattern.push_str("\\\\\\"),
                _ => (),
            }
            pattern.push(c);
        }
        pattern.push_str("\" merge=safix");
        if !text.lines().any(|line| line == pattern) {
            text.push_str(&pattern);
            text.push('\n');
        }
    }
    for group in groups(placements).into_values().filter(|g| g.len() > 1) {
        for entry in group {
            layout.remove(&entry.placement.file);
        }
    }
    for entry in placements.0.values().flat_map(|entries| entries.values()) {
        if crate::service_rotation::declared(entry) {
            layout.remove(&entry.file);
        }
    }
    layout.retain(|_, l| l.format != Format::Age);
    if workspace.signed.is_some() {
        layout.clear();
    }
    let encoded =
        serde_json::to_string(&layout).map_err(|_| fail("Cannot encode driver layout."))?;
    let scratch = Scratch::new(repo.root)?;
    let candidate = scratch.file("attributes", text.as_bytes())?;
    for (key, value) in [(LAYOUT, encoded.as_str()), (CONFIG, DRIVER)] {
        repo.run(&["config", "--local", key, value])?;
        if repo.text(&["config", "--local", "--get", key])? != value {
            return Err(fail("Git did not retain the driver configuration."));
        }
    }
    fs::rename(candidate, attributes).map_err(|_| fail("Cannot replace .gitattributes."))
}

/// Resolve only unambiguous entries in the registered document.
///
/// # Errors
/// Any failure leaves the current input intact for ordinary Git conflict handling.
pub fn drive(base: &Path, ours: &Path, theirs: &Path, path: &str) -> Result<()> {
    let git = Git::from_environment();
    let repo = Repo {
        git: &git,
        root: Path::new("."),
    };
    let decline = || fail("Resolve this conflict with safix merge.");
    if Path::new(".safix/roster").exists()
        || Path::new(".safix/statements").exists()
        || Path::new(".git/safix-trust").exists()
    {
        return Err(decline());
    }
    crate::service_rotation::refuse_records(&repo.run(&["ls-files", "-z"])?)?;
    let layouts: BTreeMap<String, Layout> = serde_json::from_slice(
        &repo.run(&["config", "--local", "--get", LAYOUT])?,
    )
    .map_err(|_| fail("Unsupported merge layout; upgrade safix and register the driver again."))?;
    let layout = layouts.get(path).ok_or_else(decline)?;
    for input in [base, ours, theirs] {
        if !input.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(decline());
        }
    }
    let audience = recipients(ours)?;
    if audience != recipients(theirs)? {
        return Err(decline());
    }
    let base = base
        .metadata()
        .map_err(|_| decline())?
        .len()
        .ne(&0)
        .then_some(base);
    let ids = Identities::from_environment()?;
    let mut entries = Entries::new();
    for (key, mut values) in compare(layout, [base, Some(ours), Some(theirs)], &ids, &audience)? {
        let side = [Side::Ours, Side::Theirs]
            .into_iter()
            .find(|s| values.agrees(*s))
            .ok_or_else(decline)?;
        if let Some(value) = values.take(side) {
            entries.insert(key, value);
        }
    }
    if entries.is_empty() {
        return Err(decline());
    }
    let scratch = Scratch::new(ours.parent().unwrap_or_else(|| Path::new(".")))?;
    let candidate = scratch.0.join("merged");
    layout.seal(&candidate, &entries, &audience, &ids)?;
    let _quiet = crate::scratch::quiet();
    if crate::scratch::interrupted().is_some() {
        return Err(decline());
    }
    fs::rename(candidate, ours).map_err(|_| decline())
}
