//! The user's own config: the one place that can weaken the access log.
//!
//! `$XDG_CONFIG_HOME/safix/config.toml`, falling back to `$HOME/.config`. A
//! repository controls a run's environment through its own tooling, so no
//! environment variable can turn the log off, move it, or lower the reason
//! requirement; only this file can, and it is refused when a repository could
//! have put it there.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use toml_edit::{Document, Item, TableLike};

use super::reason::Level;
use crate::{Error, Result};

/// The smallest cap accepted, in bytes.
pub const MIN_MAX_SIZE: u64 = 4096;

/// The cap where none is configured: 1 MiB.
pub const DEFAULT_MAX_SIZE: u64 = 1_048_576;

/// What a run does when the log is enabled and a record cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFailure {
    /// Refuse before anything is decrypted.
    Refuse,
    /// Print a warning and reveal the value without a record.
    Warn,
}

/// The settings the user's config states, with the defaults for what it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserConfig {
    /// The absolute signing key path, never supplied by declarations.
    pub signing_key: Option<PathBuf>,
    /// Whether records are written.
    pub enabled: bool,
    /// The log file the config names, or `None` for the state directory's.
    pub path: Option<PathBuf>,
    /// The size at which the log is rotated.
    pub max_size: u64,
    /// What happens when a record cannot be written.
    pub on_failure: OnFailure,
    /// The user's own reason level.
    pub require: Level,
    /// Where the config is, or would be.
    pub location: Option<PathBuf>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            signing_key: None,
            enabled: true,
            path: None,
            max_size: DEFAULT_MAX_SIZE,
            on_failure: OnFailure::Refuse,
            require: Level::Agents,
            location: location(),
        }
    }
}

impl UserConfig {
    /// The log file records go to, or `None` when no state directory can be
    /// named.
    #[must_use]
    pub fn log_path(&self) -> Option<PathBuf> {
        self.path.clone().or_else(default_log_path)
    }

    /// How a message names the config file.
    #[must_use]
    pub fn location_text(&self) -> String {
        self.location.as_ref().map_or_else(
            || "$XDG_CONFIG_HOME/safix/config.toml".to_owned(),
            |path| path.display().to_string(),
        )
    }
}

/// An absolute directory the variable names, or `$HOME/<fallback>`.
fn base(variable: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|home| home.is_absolute())
                .map(|home| home.join(fallback))
        })
}

/// Where the user config is looked for.
#[must_use]
pub fn location() -> Option<PathBuf> {
    base("XDG_CONFIG_HOME", ".config").map(|root| root.join("safix").join("config.toml"))
}

/// safix's per-user state directory, `$XDG_STATE_HOME/safix` or
/// `$HOME/.local/state/safix`.
#[must_use]
pub fn state_root() -> Option<PathBuf> {
    base("XDG_STATE_HOME", ".local/state").map(|root| root.join("safix"))
}

/// The log file under the state directory, as the picker's state is placed.
#[must_use]
pub fn default_log_path() -> Option<PathBuf> {
    state_root().map(|root| root.join("access.jsonl"))
}

/// Read the user config, or the defaults when there is none.
///
/// `repository` is the working tree a run resolves against, when there is
/// one: a config, or a log, inside it is refused.
///
/// # Errors
///
/// [`Error::UserConfigUnusable`] when the file is not a regular file, is owned
/// by neither the running user nor root, is group- or world-writable, lies
/// inside the repository, names a log inside the repository, or does not
/// parse.
pub fn load(repository: Option<&Path>) -> Result<UserConfig> {
    load_from(location(), repository)
}

fn load_from(location: Option<PathBuf>, repository: Option<&Path>) -> Result<UserConfig> {
    let Some(location) = location else {
        return Ok(UserConfig {
            location: None,
            ..UserConfig::default()
        });
    };
    let unusable = |problem: String| Error::UserConfigUnusable {
        path: location.display().to_string(),
        problem,
    };
    let metadata = match std::fs::metadata(&location) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UserConfig {
                location: Some(location),
                ..UserConfig::default()
            });
        }
        Err(cause) => return Err(unusable(format!("it cannot be read: {cause}"))),
    };
    if !metadata.is_file() {
        return Err(unusable("it is not a regular file".to_owned()));
    }
    let uid = rustix::process::getuid().as_raw();
    if metadata.uid() != uid && metadata.uid() != 0 {
        return Err(unusable(format!(
            "it is owned by uid {}, and only a file of your own or root's is read",
            metadata.uid()
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(unusable(format!(
            "its mode is {:04o}, which lets someone else rewrite it",
            metadata.mode() & 0o7777
        )));
    }
    if let Some(repository) = repository
        && inside(&location, repository)
    {
        return Err(unusable(format!(
            "it lies inside the repository {}, which could have placed it there",
            repository.display()
        )));
    }
    let text = std::fs::read_to_string(&location)
        .map_err(|cause| unusable(format!("it cannot be read: {cause}")))?;
    let mut config = parse_named(&text, &location.display().to_string())?;
    if let Some(repository) = repository
        && let Some(path) = &config.path
        && inside(path, repository)
    {
        return Err(unusable(format!(
            "[access_log] path {} lies inside the repository {}, one git add from being published",
            path.display(),
            repository.display()
        )));
    }
    config.location = Some(location);
    Ok(config)
}

/// Whether `path` lies inside `root`, comparing canonical forms where they
/// exist: the nearest existing ancestor of `path` is resolved, so a log that
/// is not written yet is still placed.
fn inside(path: &Path, root: &Path) -> bool {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(ToOwned::to_owned) else {
            break;
        };
        rest.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = std::fs::canonicalize(&existing).unwrap_or(existing);
    for name in rest.iter().rev() {
        resolved.push(name);
    }
    resolved.starts_with(&root)
}

/// Read a config's text.
///
/// # Errors
///
/// [`Error::UserConfigUnusable`] for text that is not TOML, an unknown table or
/// key, or a value of the wrong shape.
pub fn parse(text: &str) -> Result<UserConfig> {
    parse_named(text, "config.toml")
}

fn parse_named(text: &str, file: &str) -> Result<UserConfig> {
    let unusable = |problem: String| Error::UserConfigUnusable {
        path: file.to_owned(),
        problem,
    };
    let document = Document::parse(text)
        .map_err(|error| unusable(format!("it is not TOML: {}", error.message().trim_end())))?;
    let mut config = UserConfig {
        location: None,
        ..UserConfig::default()
    };
    for (key, item) in document.as_table() {
        match key {
            "signing" => {
                let signing = table(item, "[signing]", file)?;
                config.signing_key = signing.get("key").and_then(Item::as_str).map(PathBuf::from);
                if signing.len() != 1
                    || !config.signing_key.as_ref().is_some_and(|p| p.is_absolute())
                {
                    return Err(unusable(
                        "[signing] takes only an absolute `key` path".to_owned(),
                    ));
                }
            }
            "access_log" => read_log(&mut config, table(item, "[access_log]", file)?, file)?,
            "reason" => read_reason(&mut config, table(item, "[reason]", file)?, file)?,
            other => {
                return Err(unusable(format!(
                    "`{other}` is not a table this version reads"
                )));
            }
        }
    }
    Ok(config)
}

fn table<'i>(item: &'i Item, at: &str, file: &str) -> Result<&'i dyn TableLike> {
    item.as_table_like()
        .ok_or_else(|| Error::UserConfigUnusable {
            path: file.to_owned(),
            problem: format!("{at} is not a table"),
        })
}

fn read_log(config: &mut UserConfig, table: &dyn TableLike, file: &str) -> Result<()> {
    let wrong = |problem: &str| Error::UserConfigUnusable {
        path: file.to_owned(),
        problem: format!("[access_log] {problem}"),
    };
    for (key, item) in table.iter() {
        match key {
            "enabled" => {
                config.enabled = item
                    .as_bool()
                    .ok_or_else(|| wrong("`enabled` is not true or false"))?;
            }
            "path" => {
                let path = PathBuf::from(
                    item.as_str()
                        .ok_or_else(|| wrong("`path` is not a string"))?,
                );
                if !path.is_absolute() {
                    return Err(wrong("`path` is not an absolute path"));
                }
                config.path = Some(path);
            }
            "max_size" => {
                let size = item
                    .as_integer()
                    .and_then(|size| u64::try_from(size).ok())
                    .filter(|size| *size >= MIN_MAX_SIZE)
                    .ok_or_else(|| wrong("`max_size` is not a number of bytes of at least 4096"))?;
                config.max_size = size;
            }
            "on_failure" => {
                config.on_failure = match item.as_str() {
                    Some("refuse") => OnFailure::Refuse,
                    Some("warn") => OnFailure::Warn,
                    _ => return Err(wrong("`on_failure` is neither \"refuse\" nor \"warn\"")),
                };
            }
            other => return Err(wrong(&format!("`{other}` is not a key this version reads"))),
        }
    }
    Ok(())
}

fn read_reason(config: &mut UserConfig, table: &dyn TableLike, file: &str) -> Result<()> {
    let wrong = |problem: String| Error::UserConfigUnusable {
        path: file.to_owned(),
        problem: format!("[reason] {problem}"),
    };
    for (key, item) in table.iter() {
        match key {
            "require" => {
                config.require = item.as_str().and_then(Level::parse).ok_or_else(|| {
                    wrong("`require` is not \"never\", \"agents\" or \"always\"".to_owned())
                })?;
            }
            other => return Err(wrong(format!("`{other}` is not a key this version reads"))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_is_the_defaults() {
        let config = parse("").unwrap();
        assert!(config.enabled);
        assert_eq!(config.path, None);
        assert_eq!(config.max_size, DEFAULT_MAX_SIZE);
        assert_eq!(config.on_failure, OnFailure::Refuse);
        assert_eq!(config.require, Level::Agents);
    }

    #[test]
    fn every_key_is_read() {
        let config = parse(
            "[access_log]\nenabled = false\npath = \"/var/tmp/a.jsonl\"\nmax_size = 8192\n\
             on_failure = \"warn\"\n[reason]\nrequire = \"always\"\n",
        )
        .unwrap();
        assert!(!config.enabled);
        assert_eq!(config.path, Some(PathBuf::from("/var/tmp/a.jsonl")));
        assert_eq!(config.max_size, 8192);
        assert_eq!(config.on_failure, OnFailure::Warn);
        assert_eq!(config.require, Level::Always);
    }

    #[test]
    fn an_unknown_key_is_refused() {
        for text in [
            "[access_log]\nenable = false\n",
            "[audit]\nenabled = false\n",
            "[reason]\nrequired = \"never\"\n",
        ] {
            assert!(
                matches!(parse(text), Err(Error::UserConfigUnusable { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn a_malformed_value_is_refused() {
        for text in [
            "[access_log]\nenabled = \"no\"\n",
            "[access_log]\npath = \"relative/a.jsonl\"\n",
            "[access_log]\nmax_size = 10\n",
            "[access_log]\non_failure = \"ignore\"\n",
            "[reason]\nrequire = false\n",
            "[access_log\n",
        ] {
            assert!(
                matches!(parse(text), Err(Error::UserConfigUnusable { .. })),
                "{text}"
            );
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("safix-access-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("repo/sub")).unwrap();
        root.canonicalize().unwrap()
    }

    #[test]
    fn a_path_inside_the_repository_is_placed_before_it_exists() {
        let root = scratch("inside");
        assert!(inside(
            &root.join("repo/sub/not/yet.jsonl"),
            &root.join("repo")
        ));
        assert!(!inside(&root.join("elsewhere/a.jsonl"), &root.join("repo")));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_link_into_the_repository_is_inside_it() {
        let root = scratch("link");
        std::os::unix::fs::symlink(root.join("repo/sub"), root.join("link")).unwrap();
        assert!(inside(&root.join("link/a.jsonl"), &root.join("repo")));
        std::fs::remove_dir_all(root).unwrap();
    }

    fn write(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_missing_config_is_the_defaults_at_its_location() {
        let root = scratch("missing");
        let location = root.join("config/safix/config.toml");
        let config = load_from(Some(location.clone()), Some(&root.join("repo"))).unwrap();
        assert!(config.enabled);
        assert_eq!(config.location, Some(location));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_config_inside_the_repository_is_refused() {
        let root = scratch("in-repo");
        let location = root.join("repo/.config/safix/config.toml");
        write(&location, "[access_log]\nenabled = false\n", 0o600);
        let refused = load_from(Some(location), Some(&root.join("repo"))).unwrap_err();
        assert!(
            matches!(&refused, Error::UserConfigUnusable { problem, .. } if problem.contains("inside the repository")),
            "{refused}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_group_writable_config_is_refused() {
        let root = scratch("mode");
        let location = root.join("config/safix/config.toml");
        write(&location, "[access_log]\nenabled = false\n", 0o664);
        let refused = load_from(Some(location), Some(&root.join("repo"))).unwrap_err();
        assert!(
            matches!(&refused, Error::UserConfigUnusable { problem, .. } if problem.contains("0664")),
            "{refused}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_log_inside_the_repository_is_refused() {
        let root = scratch("log-in-repo");
        let location = root.join("config/safix/config.toml");
        let text = format!(
            "[access_log]\npath = \"{}\"\n",
            root.join("repo/logs/a.jsonl").display()
        );
        write(&location, &text, 0o600);
        let refused = load_from(Some(location), Some(&root.join("repo"))).unwrap_err();
        assert!(
            matches!(&refused, Error::UserConfigUnusable { problem, .. } if problem.contains("git add")),
            "{refused}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_private_config_outside_the_repository_is_read() {
        let root = scratch("read");
        let location = root.join("config/safix/config.toml");
        write(&location, "[access_log]\non_failure = \"warn\"\n", 0o644);
        let config = load_from(Some(location.clone()), Some(&root.join("repo"))).unwrap();
        assert_eq!(config.on_failure, OnFailure::Warn);
        assert_eq!(config.location, Some(location));
        std::fs::remove_dir_all(root).unwrap();
    }
}
