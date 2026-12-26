//! Which of a person's identities a cryptographic child is offered, and in
//! what order.
//!
//! A person can hold several identities at once: X25519 and hybrid age
//! identities in their identity file, the stub of a hardware key beside them
//! that a plugin answers for, SSH private keys, and a `GnuPG` keyring. Offered all
//! at once, sops tries each master key of a document against every identity in
//! the order the document lists its recipients, so a document that names a
//! card's recipient ahead of a file identity's asks for the card even where the
//! file identity would have opened it. So each kind is offered in a child of
//! its own, one after another, in the order [`ORDER_VARIABLE`] gives, and the
//! first child that opens the document ends the sequence.
//!
//! Identities the sops child would otherwise find by itself are withheld: its
//! `HOME` and `XDG_CONFIG_HOME` are `/var/empty`, so it reads no SSH key and no
//! identity file safix did not name, and its `GNUPGHOME` is the keyring only in
//! the attempt that offers it. A raw age child is offered the same identities
//! through `-i`, so a SOPS file and a raw age file open with the same keys.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ciphertext::Identities;
use crate::{Error, Result};

/// The environment variable naming which identity kinds are offered, in order.
pub const ORDER_VARIABLE: &str = "SAFIX_IDENTITY_ORDER";

/// The environment variable naming the SSH private keys offered.
pub const SSH_KEY_PATHS_VARIABLE: &str = "SAFIX_AGE_SSH_KEY_PATHS";

/// How a refusal begins when identities were offered and none opened the
/// document. [`opened_nothing`] recognises it.
const NONE_OPENS: &str = "no identity safix offered opens";

/// How a refusal begins when there was no identity to offer.
const NONE_FOUND: &str = "no identity was found to open";

/// The directory a sops child is given as `HOME` and `XDG_CONFIG_HOME`, so it
/// finds no identity by itself.
const EMPTY_HOME: &str = "/var/empty";

/// One kind of identity a person can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum IdentityKind {
    /// X25519 and hybrid post-quantum age identities, the `AGE-SECRET-KEY-`
    /// lines of the identity file and of `SOPS_AGE_KEY`.
    File,
    /// Identities a plugin answers for, such as a hardware key's stub: the
    /// `AGE-PLUGIN-` lines.
    Plugin,
    /// SSH private keys.
    Ssh,
    /// The `GnuPG` keyring.
    Pgp,
}

impl IdentityKind {
    /// The order every kind is offered in when nothing names one.
    pub const DEFAULT_ORDER: [Self; 4] = [Self::File, Self::Plugin, Self::Ssh, Self::Pgp];

    /// The name [`ORDER_VARIABLE`] spells the kind with.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Plugin => "plugin",
            Self::Ssh => "ssh",
            Self::Pgp => "pgp",
        }
    }

    /// The default order as an owned list.
    #[must_use]
    pub fn default_order() -> Vec<Self> {
        Self::DEFAULT_ORDER.to_vec()
    }
}

/// Read an order: kind names separated by commas, each at most once.
///
/// # Errors
///
/// [`Error::IdentityOrderInvalid`] for an empty list, a name that is not a
/// kind, or a kind named twice.
pub fn parse_order(text: &str) -> Result<Vec<IdentityKind>> {
    let invalid = |reason: String| Error::IdentityOrderInvalid {
        value: text.to_owned(),
        reason,
    };
    let mut order = Vec::new();
    for word in text.split(',').map(str::trim) {
        let kind = IdentityKind::DEFAULT_ORDER
            .into_iter()
            .find(|kind| kind.name() == word)
            .ok_or_else(|| {
                invalid(if word.is_empty() {
                    "it names an empty kind".to_owned()
                } else {
                    format!("'{word}' is not a kind")
                })
            })?;
        if order.contains(&kind) {
            return Err(invalid(format!("'{word}' is named twice")));
        }
        order.push(kind);
    }
    Ok(order)
}

/// The order [`ORDER_VARIABLE`] names, or every kind in the default order.
///
/// # Errors
///
/// [`Error::IdentityOrderInvalid`] for a value [`parse_order`] refuses.
pub fn order_from_environment() -> Result<Vec<IdentityKind>> {
    match std::env::var_os(ORDER_VARIABLE).filter(|value| !value.is_empty()) {
        None => Ok(IdentityKind::default_order()),
        Some(value) => parse_order(&value.to_string_lossy()),
    }
}

/// The SSH private keys offered when nothing names them: `~/.ssh/id_ed25519`
/// and `~/.ssh/id_rsa`, each where it is a file, which are the keys standalone
/// sops reads by itself.
#[must_use]
pub fn default_ssh_keys(home: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home else {
        return Vec::new();
    };
    ["id_ed25519", "id_rsa"]
        .into_iter()
        .map(|name| home.join(".ssh").join(name))
        .filter(|path| path.is_file())
        .collect()
}

/// The SSH private keys a run offers.
///
/// [`SSH_KEY_PATHS_VARIABLE`] when it is set, as a path list, and set to the
/// empty string it offers none; else the one key `SOPS_AGE_SSH_PRIVATE_KEY_FILE`
/// names; else [`default_ssh_keys`].
#[must_use]
pub fn ssh_keys_from_environment() -> Vec<PathBuf> {
    Surroundings::process().ssh_keys()
}

fn process_variable(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The environment and the platform the discovery rule reads, as values, so
/// the macOS answer is testable off macOS and no test sets a process variable.
pub(crate) struct Surroundings<'a> {
    variable: &'a dyn Fn(&str) -> Option<OsString>,
    macos: bool,
}

impl Surroundings<'static> {
    /// This process's.
    pub(crate) fn process() -> Self {
        Self {
            variable: &process_variable,
            macos: cfg!(target_os = "macos"),
        }
    }
}

impl Surroundings<'_> {
    fn nonempty(&self, name: &str) -> Option<OsString> {
        (self.variable)(name).filter(|value| !value.is_empty())
    }

    fn home(&self) -> Option<PathBuf> {
        self.nonempty("HOME").map(PathBuf::from)
    }

    /// Where the age identity file is looked for when no variable names one,
    /// in order: under `XDG_CONFIG_HOME` alone where it is set, and otherwise
    /// under `~/.config`, then on macOS under `~/Library/Application Support`,
    /// which is where standalone sops keeps it there.
    fn default_identity_files(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(root) = self.nonempty("XDG_CONFIG_HOME") {
            roots.push(PathBuf::from(root));
        } else if let Some(home) = self.home() {
            roots.push(home.join(".config"));
            if self.macos {
                roots.push(home.join("Library/Application Support"));
            }
        }
        for root in &mut roots {
            root.push("sops/age/keys.txt");
        }
        roots
    }

    /// Every age identity file there is, in the order they are looked for,
    /// each with the variable that names it. The first is the one offered.
    fn identity_files(&self) -> Vec<(Option<&'static str>, PathBuf)> {
        ["SOPS_AGE_KEY_FILE", "SAFIX_AGE_KEY_FILE"]
            .into_iter()
            .filter_map(|name| Some((Some(name), PathBuf::from(self.nonempty(name)?))))
            .chain(
                self.default_identity_files()
                    .into_iter()
                    .filter(|path| path.is_file())
                    .map(|path| (None, path)),
            )
            .collect()
    }

    /// The age identity file a run offers.
    pub(crate) fn identity_file(&self) -> Option<PathBuf> {
        self.identity_files()
            .into_iter()
            .next()
            .map(|(_, path)| path)
    }

    /// The default identity file an identity is appended to: the one a run
    /// reads where there is one, so a new file never hides the identities of
    /// an older one, and otherwise the first place looked in.
    pub(crate) fn default_identity_file(&self) -> PathBuf {
        let places = self.default_identity_files();
        places
            .iter()
            .find(|path| path.is_file())
            .or_else(|| places.first())
            .cloned()
            .unwrap_or_else(|| PathBuf::from(".config/sops/age/keys.txt"))
    }

    fn ssh_keys(&self) -> Vec<PathBuf> {
        if let Some(paths) = (self.variable)(SSH_KEY_PATHS_VARIABLE) {
            return std::env::split_paths(&paths)
                .filter(|path| !path.as_os_str().is_empty())
                .collect();
        }
        if let Some(path) = self.nonempty("SOPS_AGE_SSH_PRIVATE_KEY_FILE") {
            return vec![PathBuf::from(path)];
        }
        default_ssh_keys(self.home().as_deref())
    }

    /// The keyrings looked for when no variable names one, in order.
    fn default_keyrings(&self) -> Vec<PathBuf> {
        let home = self.home();
        self.nonempty("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".local/share")))
            .map(|data| data.join("safix/gnupg"))
            .into_iter()
            .chain(home.map(|home| home.join(".gnupg")))
            .collect()
    }

    /// The `GnuPG` keyring a run offers. A default one counts only where it is
    /// a directory and not a link to one.
    pub(crate) fn keyring(&self) -> Option<PathBuf> {
        self.nonempty("GNUPGHOME")
            .or_else(|| self.nonempty("SAFIX_GNUPGHOME"))
            .map(PathBuf::from)
            .or_else(|| {
                self.default_keyrings().into_iter().find(|path| {
                    std::fs::symlink_metadata(path)
                        .is_ok_and(|metadata| metadata.file_type().is_dir())
                })
            })
    }

    /// Where each kind was looked for and what was found there, one line each,
    /// then what to set.
    fn searched(&self, order: &[IdentityKind], attempts: &[Attempt], sops: bool) -> String {
        let mut text = format!(
            "\n\nsafix looked for an identity in the order {}, which {}:\n",
            order
                .iter()
                .map(|kind| kind.name())
                .collect::<Vec<_>>()
                .join(","),
            if self.nonempty(ORDER_VARIABLE).is_some() {
                "SAFIX_IDENTITY_ORDER names"
            } else {
                "is the default"
            }
        );
        for kind in order {
            let found = match kind {
                IdentityKind::File => self.searched_file(),
                IdentityKind::Plugin => {
                    let held = attempts
                        .iter()
                        .any(|attempt| attempt.kind == Some(IdentityKind::Plugin));
                    let found = if held {
                        "the ones offered above"
                    } else {
                        "none in the identity file or SOPS_AGE_KEY"
                    };
                    found.to_owned()
                }
                IdentityKind::Ssh => self.searched_ssh(),
                IdentityKind::Pgp if !sops => {
                    String::from("not offered, because age opens nothing with a GnuPG key")
                }
                IdentityKind::Pgp => self.searched_keyring(),
            };
            let _ = write!(text, "\n  {}: {found}", kind.name());
        }
        let left_out: Vec<&str> = IdentityKind::DEFAULT_ORDER
            .into_iter()
            .filter(|kind| !order.contains(kind))
            .map(IdentityKind::name)
            .collect();
        if !left_out.is_empty() {
            let _ = write!(
                text,
                "\n  not offered, because {ORDER_VARIABLE} leaves it out: {}",
                left_out.join(", ")
            );
        }
        text.push_str(
            "\n\nName an identity file in SOPS_AGE_KEY_FILE or SAFIX_AGE_KEY_FILE, SSH private \
             keys in SAFIX_AGE_SSH_KEY_PATHS with ':' between them, or a GnuPG keyring in \
             GNUPGHOME or SAFIX_GNUPGHOME. Where you hold no identity that opens it, someone \
             who does has to add your recipient to its audience and run safix fix.",
        );
        text
    }

    fn searched_file(&self) -> String {
        let files = self.identity_files();
        let mut found = if let Some((named_by, path)) = files.first() {
            let mut found = path.display().to_string();
            if let Some(name) = named_by {
                let _ = write!(found, ", which {name} names");
                if !path.exists() {
                    found.push_str(" and which does not exist");
                }
            }
            found
        } else {
            let places: Vec<String> = self
                .default_identity_files()
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            let mut found =
                String::from("none; SOPS_AGE_KEY_FILE and SAFIX_AGE_KEY_FILE are unset");
            if !places.is_empty() {
                let _ = write!(found, ", and there is no {}", places.join(" and no "));
            }
            found
        };
        for (_, path) in files.iter().skip(1) {
            if files.first().is_some_and(|(_, first)| first != path) {
                let _ = write!(
                    found,
                    "; not {}, because only the first identity file found is offered",
                    path.display()
                );
            }
        }
        if self.nonempty("SOPS_AGE_KEY").is_some() {
            found.push_str("; and the text of SOPS_AGE_KEY");
        }
        found
    }

    fn searched_ssh(&self) -> String {
        let keys = self.ssh_keys();
        let named_by = if (self.variable)(SSH_KEY_PATHS_VARIABLE).is_some() {
            Some(SSH_KEY_PATHS_VARIABLE)
        } else if self.nonempty("SOPS_AGE_SSH_PRIVATE_KEY_FILE").is_some() {
            Some("SOPS_AGE_SSH_PRIVATE_KEY_FILE")
        } else {
            None
        };
        let mut found = if keys.is_empty() {
            match named_by {
                Some(name) => format!("none, because {name} is set and empty"),
                None => String::from(
                    "none; SAFIX_AGE_SSH_KEY_PATHS and SOPS_AGE_SSH_PRIVATE_KEY_FILE are unset, \
                     and there is no ~/.ssh/id_ed25519 and no ~/.ssh/id_rsa",
                ),
            }
        } else {
            let shown: Vec<String> = keys
                .iter()
                .map(|path| {
                    let missing = if path.exists() {
                        ""
                    } else {
                        " (which does not exist)"
                    };
                    format!("{}{missing}", path.display())
                })
                .collect();
            let mut found = shown.join(", ");
            if let Some(name) = named_by {
                let _ = write!(found, ", which {name} names");
            }
            found
        };
        if let Some(name) = named_by {
            for path in default_ssh_keys(self.home().as_deref()) {
                if !keys.contains(&path) {
                    let _ = write!(
                        found,
                        "; not {}, because {name} replaces the default keys",
                        path.display()
                    );
                }
            }
        }
        if self.nonempty("SOPS_AGE_SSH_PRIVATE_KEY_CMD").is_some() {
            found.push_str(
                "; SOPS_AGE_SSH_PRIVATE_KEY_CMD is set and safix does not run it, so name the \
                 key's file in SAFIX_AGE_SSH_KEY_PATHS",
            );
        }
        found
    }

    fn searched_keyring(&self) -> String {
        for name in ["GNUPGHOME", "SAFIX_GNUPGHOME"] {
            if let Some(path) = self.nonempty(name) {
                return format!("{}, which {name} names", PathBuf::from(path).display());
            }
        }
        if let Some(path) = self.keyring() {
            return path.display().to_string();
        }
        let places: Vec<String> = self
            .default_keyrings()
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        let mut found = String::from("none; GNUPGHOME and SAFIX_GNUPGHOME are unset");
        if !places.is_empty() {
            let _ = write!(found, ", and there is no {}", places.join(" and no "));
        }
        found
    }
}

/// What one operation offered, kept so that its refusal can say so. Nothing is
/// looked up until a refusal asks.
#[derive(Clone, Copy)]
pub(crate) struct Offered<'a> {
    pub(crate) identities: &'a Identities,
    pub(crate) attempts: &'a [Attempt],
    /// Whether the children are sops rather than age.
    pub(crate) sops: bool,
}

impl<'a> Offered<'a> {
    /// What a run of sops children offered.
    pub(crate) const fn to_sops(identities: &'a Identities, attempts: &'a [Attempt]) -> Self {
        Self {
            identities,
            attempts,
            sops: true,
        }
    }

    /// That none of the identities opened `what`, and what they were.
    pub(crate) fn sentence(&self, what: &str) -> String {
        match describe(self.attempts) {
            Some(offered) => format!("{NONE_OPENS} {what}; it offered {offered}"),
            None => format!("{NONE_FOUND} {what}"),
        }
    }

    /// Where the identities came from and what to set, for the end of the
    /// refusal [`Self::sentence`] begins.
    pub(crate) fn detail(&self) -> String {
        if self.identities.inherit_environment {
            Surroundings::process().searched(&self.identities.order, self.attempts, self.sops)
        } else {
            String::from(
                "\n\nOnly the identities this run was given are offered; none is taken from \
                 the environment.",
            )
        }
    }
}

/// Whether a refusal's cause says no identity opened the document, rather than
/// that something else went wrong with it.
pub(crate) fn opened_nothing(cause: &str) -> bool {
    cause.contains(NONE_OPENS) || cause.contains(NONE_FOUND)
}

/// Whether `error` is the refusal of a document no identity opened.
pub(crate) fn is_unopened(error: &crate::Error) -> bool {
    matches!(error, crate::Error::DocumentOperation { cause, .. } if opened_nothing(cause))
}

/// Age identity text classified by kind, from the identity file and from
/// `SOPS_AGE_KEY`.
#[derive(Default)]
struct AgeLines {
    file: Zeroizing<Vec<u8>>,
    plugin: Zeroizing<Vec<u8>>,
}

impl AgeLines {
    /// The lines of plugin identities, or of the others.
    fn of(&self, plugin: bool) -> &[u8] {
        if plugin { &self.plugin } else { &self.file }
    }

    fn add(&mut self, words: &[u8]) {
        for word in words
            .split(u8::is_ascii_whitespace)
            .filter(|word| !word.is_empty())
        {
            let target = if word.starts_with(b"AGE-PLUGIN-") {
                &mut self.plugin
            } else {
                &mut self.file
            };
            target.extend_from_slice(word);
            target.push(b'\n');
        }
    }

    fn add_lines(&mut self, text: &[u8]) {
        for line in text.split(|byte| *byte == b'\n') {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with(b"#") {
                continue;
            }
            self.add(line);
        }
    }
}

/// What one attempt offers of the age identities.
struct AgeOffer {
    /// An identity file named by path, read by the child itself.
    file: Option<PathBuf>,
    /// Identities handed over as text: to sops in `SOPS_AGE_KEY`, to age on
    /// its standard input.
    text: Zeroizing<Vec<u8>>,
    /// Where they came from, as a refusal names it.
    places: Vec<String>,
}

/// One child's worth of identities.
pub(crate) struct Attempt {
    kind: Option<IdentityKind>,
    age: Option<AgeOffer>,
    ssh: Option<PathBuf>,
    gnupg: Option<PathBuf>,
    /// Whether an ambient `SOPS_AGE_KEY_CMD` is passed on to sops.
    key_command: bool,
    inherit: bool,
}

impl Attempt {
    /// An attempt offering nothing, so the child's own refusal names what it
    /// looked for.
    fn bare(identities: &Identities) -> Self {
        Self {
            kind: None,
            age: None,
            ssh: None,
            gnupg: None,
            key_command: false,
            inherit: identities.inherit_environment,
        }
    }

    /// Whether this attempt offers anything a raw age child can use.
    fn offers_age(&self) -> bool {
        self.age.is_some() || self.ssh.is_some()
    }

    /// Give a sops child exactly this attempt's identities.
    pub(crate) fn apply_to_sops(&self, command: &mut Command) {
        withhold_from_sops(command, self.inherit);
        if let Some(home) = &self.gnupg {
            command.env("GNUPGHOME", home);
        }
        if let Some(age) = &self.age {
            if let Some(file) = &age.file {
                command.env("SOPS_AGE_KEY_FILE", file);
            }
            if !age.text.is_empty() {
                command.env("SOPS_AGE_KEY", std::ffi::OsStr::from_bytes(&age.text));
            }
        }
        if self.key_command
            && let Some(value) = nonempty("SOPS_AGE_KEY_CMD")
        {
            command.env("SOPS_AGE_KEY_CMD", value);
        }
        if let Some(path) = &self.ssh {
            command.env("SOPS_AGE_SSH_PRIVATE_KEY_FILE", path);
        }
    }

    /// Give an `age --decrypt` child this attempt's identities, returning what
    /// it reads on its standard input.
    pub(crate) fn apply_to_age<'a>(&'a self, command: &mut Command) -> Option<&'a [u8]> {
        let mut input = None;
        if let Some(age) = &self.age {
            if let Some(file) = &age.file {
                command.arg("-i").arg(file);
            }
            if !age.text.is_empty() {
                command.arg("-i").arg("-");
                input = Some(age.text.as_slice());
            }
        }
        if let Some(path) = &self.ssh {
            command.arg("-i").arg(path);
        }
        input
    }
}

fn nonempty(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// Remove every identity a sops child could find by itself.
///
/// `HOME` and `XDG_CONFIG_HOME` go to an empty directory so sops reads neither
/// `~/.ssh/id_ed25519`, `~/.ssh/id_rsa` nor its default identity file, and
/// `GNUPGHOME` to an empty keyring. What an attempt offers is set after this.
pub(crate) fn withhold_from_sops(command: &mut Command, inherit: bool) {
    for variable in [
        "SOPS_AGE_KEY",
        "SOPS_AGE_KEY_CMD",
        "SOPS_AGE_KEY_FILE",
        "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
        "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
        "GNUPGHOME",
    ] {
        command.env_remove(variable);
    }
    if !inherit {
        for variable in [
            "SSH_AUTH_SOCK",
            "GPG_AGENT_INFO",
            "VAULT_TOKEN",
            "VAULT_ADDR",
        ] {
            command.env_remove(variable);
        }
    }
    command
        .env("HOME", EMPTY_HOME)
        .env("XDG_CONFIG_HOME", EMPTY_HOME)
        .env("SOPS_AGE_KEY_FILE", "/dev/null")
        .env("GNUPGHOME", Path::new(EMPTY_HOME).join(".gnupg"));
}

/// The identity file's age lines, and whether it can be named by path.
struct IdentityFile {
    path: PathBuf,
    lines: AgeLines,
    /// Whether the file is plaintext, so a child can read it itself.
    plain: bool,
}

fn read_identity_file(path: &Path, needed: bool) -> Result<Option<IdentityFile>> {
    let Ok(bytes) = std::fs::read(path).map(Zeroizing::new) else {
        // A file that cannot be read is named anyway, so the child that reads
        // it says why.
        return Ok(Some(IdentityFile {
            path: path.to_path_buf(),
            lines: AgeLines {
                file: Zeroizing::new(Vec::new()),
                plugin: Zeroizing::new(Vec::new()),
            },
            plain: true,
        }));
    };
    let mut lines = AgeLines::default();
    if crate::passphrase::is_encrypted(&bytes) {
        if !needed {
            return Ok(None);
        }
        let unlocked = crate::passphrase::unlocked(path)?;
        lines.add_lines(&unlocked);
        return Ok(Some(IdentityFile {
            path: path.to_path_buf(),
            lines,
            plain: false,
        }));
    }
    lines.add_lines(&bytes);
    Ok(Some(IdentityFile {
        path: path.to_path_buf(),
        lines,
        plain: true,
    }))
}

/// The identities `SOPS_AGE_KEY` holds, where the run takes any from the
/// environment.
fn ambient_lines(identities: &Identities) -> AgeLines {
    let mut ambient = AgeLines::default();
    if identities.inherit_environment
        && let Some(text) = nonempty("SOPS_AGE_KEY")
    {
        ambient.add(text.to_string_lossy().as_bytes());
    }
    ambient
}

/// The attempts a decryption makes, in order, one per kind present and one per
/// SSH key.
///
/// An attempt offering nothing stands in for an empty list, so the child's
/// own refusal still names where it looked.
///
/// # Errors
///
/// What unlocking a passphrase-encrypted identity file refuses with.
pub(crate) fn attempts(identities: &Identities, sops: bool) -> Result<Vec<Attempt>> {
    let order = &identities.order;
    let wants_age = order
        .iter()
        .any(|kind| matches!(kind, IdentityKind::File | IdentityKind::Plugin));
    let file = match &identities.age_key_file {
        Some(path) => read_identity_file(path, wants_age)?,
        None => None,
    };
    let ambient = ambient_lines(identities);
    let key_command =
        sops && identities.inherit_environment && nonempty("SOPS_AGE_KEY_CMD").is_some();

    let mut attempts = Vec::new();
    for kind in order {
        match kind {
            IdentityKind::File | IdentityKind::Plugin => {
                let plugin = *kind == IdentityKind::Plugin;
                let mut text = Zeroizing::new(Vec::new());
                let mut named = None;
                let mut places = Vec::new();
                if let Some(file) = &file {
                    let own = file.lines.of(plugin);
                    if file.plain && file.lines.of(!plugin).is_empty() {
                        // The whole file is of this kind, or unreadable: the
                        // child reads it by path rather than safix handing its
                        // contents over.
                        if !own.is_empty() || !plugin {
                            named = Some(file.path.clone());
                        }
                    } else {
                        text.extend_from_slice(own);
                    }
                    if named.is_some() || !text.is_empty() {
                        places.push(file.path.display().to_string());
                    }
                }
                let given = ambient.of(plugin);
                if !given.is_empty() {
                    text.extend_from_slice(given);
                    places.push(String::from("SOPS_AGE_KEY"));
                }
                let commanded = key_command && !plugin;
                if commanded {
                    places.push(String::from("what SOPS_AGE_KEY_CMD prints"));
                }
                if named.is_none() && text.is_empty() && !commanded {
                    continue;
                }
                let age = AgeOffer {
                    file: named,
                    text,
                    places,
                };
                attempts.push(Attempt {
                    kind: Some(*kind),
                    age: Some(age),
                    ssh: None,
                    gnupg: None,
                    key_command: commanded,
                    inherit: identities.inherit_environment,
                });
            }
            IdentityKind::Ssh => {
                for path in &identities.age_ssh_key_paths {
                    attempts.push(Attempt {
                        kind: Some(IdentityKind::Ssh),
                        age: None,
                        ssh: Some(path.clone()),
                        gnupg: None,
                        key_command: false,
                        inherit: identities.inherit_environment,
                    });
                }
            }
            IdentityKind::Pgp => {
                if sops && let Some(home) = &identities.gnupg_home {
                    attempts.push(Attempt {
                        kind: Some(IdentityKind::Pgp),
                        age: None,
                        ssh: None,
                        gnupg: Some(home.clone()),
                        key_command: false,
                        inherit: identities.inherit_environment,
                    });
                }
            }
        }
    }
    if !sops {
        attempts.retain(Attempt::offers_age);
    }
    if attempts.is_empty() {
        attempts.push(Attempt::bare(identities));
    }
    Ok(attempts)
}

/// A sentence naming what a sequence of attempts offered, in order, for the
/// refusal that follows when none of them opened a document.
pub(crate) fn describe(attempts: &[Attempt]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for attempt in attempts {
        let mut part = String::new();
        match attempt.kind {
            None => continue,
            Some(IdentityKind::File | IdentityKind::Plugin) => {
                let what = if attempt.kind == Some(IdentityKind::File) {
                    "age identities"
                } else {
                    "plugin identities"
                };
                let _ = write!(part, "the {what}");
                if let Some(age) = &attempt.age {
                    let _ = write!(part, " in {}", age.places.join(" and "));
                }
            }
            Some(IdentityKind::Ssh) => {
                if let Some(path) = &attempt.ssh {
                    let _ = write!(part, "the SSH key {}", path.display());
                }
            }
            Some(IdentityKind::Pgp) => {
                if let Some(home) = &attempt.gnupg {
                    let _ = write!(part, "the GnuPG keyring {}", home.display());
                }
            }
        }
        parts.push(part);
    }
    (!parts.is_empty()).then(|| parts.join(", then "))
}

#[cfg(test)]
mod tests {
    use super::{IdentityKind, Surroundings, attempts, describe, parse_order};
    use crate::ciphertext::Identities;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    const SOFTWARE: &str =
        "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";
    const CARD: &str = "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQ";

    fn scratch(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("safix-offer-{name}-{}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn explicit(file: Option<PathBuf>, ssh: Vec<PathBuf>, order: Vec<IdentityKind>) -> Identities {
        Identities {
            age_key_file: file,
            age_ssh_key_paths: ssh,
            gnupg_home: Some(PathBuf::from("/keyring")),
            order,
            inherit_environment: false,
        }
    }

    fn kinds(attempts: &[super::Attempt]) -> Vec<Option<IdentityKind>> {
        attempts.iter().map(|attempt| attempt.kind).collect()
    }

    #[test]
    fn an_order_names_each_kind_once_and_nothing_else() {
        assert_eq!(
            parse_order("plugin, file").unwrap(),
            [IdentityKind::Plugin, IdentityKind::File]
        );
        for refused in ["", "file,", "file,file", "card", "file;ssh"] {
            assert!(parse_order(refused).is_err(), "{refused:?} was accepted");
        }
    }

    #[test]
    fn a_file_holding_a_card_stub_offers_its_software_identity_first_and_alone() {
        let path = scratch("mixed", &format!("# public key: x\n{SOFTWARE}\n{CARD}\n"));
        let found = attempts(
            &explicit(Some(path.clone()), vec![], IdentityKind::default_order()),
            true,
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            kinds(&found),
            [
                Some(IdentityKind::File),
                Some(IdentityKind::Plugin),
                Some(IdentityKind::Pgp)
            ]
        );
        let first = found.first().unwrap().age.as_ref().unwrap();
        assert!(first.file.is_none(), "a mixed file was named whole");
        assert_eq!(first.text.as_slice(), format!("{SOFTWARE}\n").as_bytes());
        let second = found.get(1).unwrap().age.as_ref().unwrap();
        assert_eq!(second.text.as_slice(), format!("{CARD}\n").as_bytes());
    }

    #[test]
    fn a_file_of_one_kind_is_named_by_path_and_its_contents_are_not_handed_over() {
        let path = scratch("plain", &format!("# public key: x\n{SOFTWARE}\n"));
        let found = attempts(
            &explicit(Some(path.clone()), vec![], IdentityKind::default_order()),
            false,
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(kinds(&found), [Some(IdentityKind::File)]);
        let age = found.first().unwrap().age.as_ref().unwrap();
        assert_eq!(age.file.as_deref(), Some(path.as_path()));
        assert!(age.text.is_empty());
    }

    #[test]
    fn the_order_decides_which_kind_is_offered_first_and_which_not_at_all() {
        let path = scratch("order", &format!("{SOFTWARE}\n{CARD}\n"));
        let ssh = vec![PathBuf::from("/a/id_ed25519"), PathBuf::from("/a/id_rsa")];
        let found = attempts(
            &explicit(
                Some(path.clone()),
                ssh.clone(),
                vec![IdentityKind::Ssh, IdentityKind::Plugin],
            ),
            true,
        )
        .unwrap();
        assert_eq!(
            kinds(&found),
            [
                Some(IdentityKind::Ssh),
                Some(IdentityKind::Ssh),
                Some(IdentityKind::Plugin)
            ]
        );
        assert_eq!(found.first().unwrap().ssh.as_ref(), ssh.first());
        assert_eq!(found.get(1).unwrap().ssh.as_ref(), ssh.get(1));
        let raw = attempts(
            &explicit(Some(path.clone()), vec![], vec![IdentityKind::Pgp]),
            false,
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(kinds(&raw), [None], "a raw age file was offered a keyring");
    }

    #[test]
    fn nothing_found_is_one_bare_attempt_and_describes_nothing() {
        let found = attempts(&explicit(None, vec![], vec![IdentityKind::File]), true).unwrap();
        assert_eq!(kinds(&found), [None]);
        assert_eq!(describe(&found), None);
    }

    #[test]
    fn the_description_names_every_attempt_in_order() {
        let found = attempts(
            &explicit(
                None,
                vec![PathBuf::from("/a/id_ed25519")],
                IdentityKind::default_order(),
            ),
            true,
        )
        .unwrap();
        assert_eq!(
            describe(&found).unwrap(),
            "the SSH key /a/id_ed25519, then the GnuPG keyring /keyring"
        );
    }

    /// A home of its own, removed when the test ends.
    struct Home(PathBuf);

    impl Home {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("safix-home-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn holds(&self, relative: &str) -> PathBuf {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "").unwrap();
            path
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// An environment holding `HOME` and `set`.
    fn environment(home: &Path, set: &'static [(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let home = home.as_os_str().to_owned();
        move |name| {
            if name == "HOME" {
                return Some(home.clone());
            }
            set.iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    const CONFIG: &str = ".config/sops/age/keys.txt";
    const LIBRARY: &str = "Library/Application Support/sops/age/keys.txt";

    /// On macOS an identity file only where standalone sops keeps it is found,
    /// as the sops of 0.6.2 found it, and appended to rather than hidden by a
    /// new one; elsewhere, and under `XDG_CONFIG_HOME`, it is not looked for.
    #[test]
    fn the_macos_default_of_standalone_sops_is_found_after_the_config_directory() {
        let home = Home::new("macos");
        let config = home.0.join(CONFIG);
        let plain = environment(&home.0, &[]);
        let mac = Surroundings {
            variable: &plain,
            macos: true,
        };
        assert_eq!(
            mac.default_identity_file(),
            config,
            "an identity minted where there is none goes under ~/.config"
        );

        let library = home.holds(LIBRARY);
        assert_eq!(mac.identity_file(), Some(library.clone()));
        assert_eq!(mac.default_identity_file(), library);
        let linux = Surroundings {
            variable: &plain,
            macos: false,
        };
        assert_eq!(linux.identity_file(), None);
        let xdg = environment(&home.0, &[("XDG_CONFIG_HOME", "/nonexistent")]);
        let elsewhere = Surroundings {
            variable: &xdg,
            macos: true,
        };
        assert_eq!(elsewhere.identity_file(), None);

        home.holds(CONFIG);
        assert_eq!(mac.identity_file(), Some(config));
        let said = mac.searched_file();
        assert!(
            said.contains(&format!("; not {}", library.display())),
            "{said}"
        );
    }

    #[test]
    fn a_search_that_found_nothing_names_every_place_and_variable() {
        let home = Home::new("nothing");
        let plain = environment(&home.0, &[]);
        let said = Surroundings {
            variable: &plain,
            macos: true,
        }
        .searched(&IdentityKind::DEFAULT_ORDER, &[], true);
        let at = home.0.display();
        for expected in [
            String::from("in the order file,plugin,ssh,pgp, which is the default"),
            format!("there is no {at}/{CONFIG} and no {at}/{LIBRARY}"),
            String::from("SAFIX_AGE_SSH_KEY_PATHS and SOPS_AGE_SSH_PRIVATE_KEY_FILE are unset"),
            format!("there is no {at}/.local/share/safix/gnupg and no {at}/.gnupg"),
        ] {
            assert!(said.contains(&expected), "no {expected:?} in:\n{said}");
        }
    }

    /// A variable that takes a default key out of the offer, or that safix does
    /// not read, is named as the reason.
    #[test]
    fn a_variable_that_withholds_an_identity_is_named() {
        let home = Home::new("withheld");
        let default = home.holds(".ssh/id_ed25519");
        let set = environment(
            &home.0,
            &[
                ("SAFIX_AGE_SSH_KEY_PATHS", "/elsewhere/key"),
                ("SOPS_AGE_SSH_PRIVATE_KEY_CMD", "print-a-key"),
                ("SAFIX_IDENTITY_ORDER", "ssh"),
            ],
        );
        let replaced = Surroundings {
            variable: &set,
            macos: false,
        }
        .searched(&[IdentityKind::Ssh], &[], true);
        for expected in [
            String::from("/elsewhere/key (which does not exist)"),
            format!(
                "not {}, because SAFIX_AGE_SSH_KEY_PATHS replaces the default keys",
                default.display()
            ),
            String::from("SOPS_AGE_SSH_PRIVATE_KEY_CMD is set and safix does not run it"),
            String::from("SAFIX_IDENTITY_ORDER leaves it out: file, plugin, pgp"),
        ] {
            assert!(
                replaced.contains(&expected),
                "no {expected:?} in:\n{replaced}"
            );
        }
        assert!(!replaced.contains("print-a-key"), "{replaced}");

        let empty = environment(&home.0, &[("SAFIX_AGE_SSH_KEY_PATHS", "")]);
        let emptied = Surroundings {
            variable: &empty,
            macos: false,
        }
        .searched_ssh();
        assert!(
            emptied.contains("none, because SAFIX_AGE_SSH_KEY_PATHS is set and empty"),
            "{emptied}"
        );
    }
}
