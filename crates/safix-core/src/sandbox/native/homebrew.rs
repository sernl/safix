//! Resolve the exact Homebrew install names dyld consults before following
//! an opt link to an already readable Cellar library.
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;
use std::process::Command;

use crate::error::Result;

pub(super) fn metadata(generator: &str, client: &str, binary: &Path) -> Result<String> {
    let Some(prefix) = ["/opt/homebrew", "/usr/local"]
        .into_iter()
        .map(Path::new)
        .find(|p| binary.starts_with(p))
    else {
        return Ok(String::new());
    };
    let reject = || {
        super::unavailable(
            generator,
            client,
            "cannot resolve Homebrew client libraries inside the Cellar; check otool and the client installation",
        )
    };
    let cellar = prefix.join("Cellar");
    let opt = prefix.join("opt");
    let mut allowed = BTreeSet::new();
    for path in binary.ancestors().skip(2) {
        allowed.insert(path.to_owned());
    }
    let mut pending = vec![binary.to_owned()];
    let mut seen = BTreeSet::new();
    while !pending.is_empty() {
        let deps = Command::new("/usr/bin/otool")
            .env_clear()
            .arg("-L")
            .args(&pending)
            .output()
            .map_err(|_| reject())?;
        if !deps.status.success() {
            return Err(reject());
        }
        pending.clear();
        for line in std::str::from_utf8(&deps.stdout)
            .map_err(|_| reject())?
            .lines()
        {
            let Some((name, _)) = line.trim_start().split_once(" (compatibility version ") else {
                continue;
            };
            let library = Path::new(name);
            if !library.starts_with(prefix) {
                continue;
            }
            if let Ok(relative) = library.strip_prefix(&opt) {
                let package = opt.join(relative.iter().next().ok_or_else(reject)?);
                if !package.canonicalize().is_ok_and(|p| p.starts_with(&cellar)) {
                    return Err(reject());
                }
                allowed.insert(package);
            }
            let real = library.canonicalize().map_err(|_| reject())?;
            if !real.starts_with(&cellar) {
                return Err(reject());
            }
            if seen.insert(real.clone()) {
                pending.push(real);
            }
        }
    }
    let mut profile = String::new();
    for path in allowed {
        let name = path.to_str().ok_or_else(reject)?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/@._+-".contains(&b))
        {
            return Err(reject());
        }
        writeln!(profile, "(allow file-read-metadata (literal \"{name}\"))")
            .map_err(|_| reject())?;
    }
    Ok(profile)
}
