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

/// The directory a sops child is given as `HOME` and `XDG_CONFIG_HOME`, so it
/// finds no identity by itself.
const EMPTY_HOME: &str = "/var/empty";

/// One kind of identity a person can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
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
    if let Some(paths) = std::env::var_os(SSH_KEY_PATHS_VARIABLE) {
        return std::env::split_paths(&paths)
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
    }
    if let Some(path) =
        std::env::var_os("SOPS_AGE_SSH_PRIVATE_KEY_FILE").filter(|value| !value.is_empty())
    {
        return vec![PathBuf::from(path)];
    }
    default_ssh_keys(
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .as_deref(),
    )
}

/// Age identity text classified by kind, from the identity file and from
/// `SOPS_AGE_KEY`.
#[derive(Default)]
struct AgeLines {
    file: Zeroizing<Vec<u8>>,
    plugin: Zeroizing<Vec<u8>>,
}

impl AgeLines {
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
    let mut ambient = AgeLines::default();
    if identities.inherit_environment
        && let Some(text) = nonempty("SOPS_AGE_KEY")
    {
        ambient.add(text.to_string_lossy().as_bytes());
    }
    let key_command =
        sops && identities.inherit_environment && nonempty("SOPS_AGE_KEY_CMD").is_some();

    let mut attempts = Vec::new();
    for kind in order {
        match kind {
            IdentityKind::File | IdentityKind::Plugin => {
                let pick = |lines: &AgeLines| -> Zeroizing<Vec<u8>> {
                    Zeroizing::new(if *kind == IdentityKind::File {
                        lines.file.to_vec()
                    } else {
                        lines.plugin.to_vec()
                    })
                };
                let mut text = Zeroizing::new(Vec::new());
                let mut named = None;
                if let Some(file) = &file {
                    let other = if *kind == IdentityKind::File {
                        &file.lines.plugin
                    } else {
                        &file.lines.file
                    };
                    let own = pick(&file.lines);
                    if file.plain && other.is_empty() {
                        // The whole file is of this kind, or unreadable: the
                        // child reads it by path rather than safix handing its
                        // contents over.
                        if !own.is_empty() || *kind == IdentityKind::File {
                            named = Some(file.path.clone());
                        }
                    } else {
                        text.extend_from_slice(&own);
                    }
                }
                text.extend_from_slice(&pick(&ambient));
                let commanded = key_command && *kind == IdentityKind::File;
                if named.is_none() && text.is_empty() && !commanded {
                    continue;
                }
                attempts.push(Attempt {
                    kind: Some(*kind),
                    age: Some(AgeOffer { file: named, text }),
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

/// Every kind the order names, offered to one sops child at once.
///
/// For the sops runs that are not repeated per kind: `fix`'s re-wrap and its
/// data-key replacement. sops takes one SSH key from the environment, so the
/// first SSH key is offered.
///
/// # Errors
///
/// What unlocking a passphrase-encrypted identity file refuses with.
pub(crate) fn combined(identities: &Identities) -> Result<Attempt> {
    let separate = attempts(identities, true)?;
    let mut text = Zeroizing::new(Vec::new());
    let mut files = Vec::new();
    let mut combined = Attempt::bare(identities);
    for attempt in separate {
        if let Some(age) = attempt.age {
            files.extend(age.file);
            text.extend_from_slice(&age.text);
        }
        combined.key_command |= attempt.key_command;
        if combined.ssh.is_none() {
            combined.ssh = attempt.ssh;
        }
        if combined.gnupg.is_none() {
            combined.gnupg = attempt.gnupg;
        }
        if combined.kind.is_none() {
            combined.kind = attempt.kind;
        }
    }
    let file = files.into_iter().next();
    if file.is_some() || !text.is_empty() {
        combined.age = Some(AgeOffer { file, text });
    }
    Ok(combined)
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
                    match (&age.file, age.text.is_empty()) {
                        (Some(file), true) => {
                            let _ = write!(part, " in {}", file.display());
                        }
                        (Some(file), false) => {
                            let _ = write!(part, " in {} and SOPS_AGE_KEY", file.display());
                        }
                        (None, _) => {}
                    }
                }
                if attempt.key_command {
                    part.push_str(" and SOPS_AGE_KEY_CMD");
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
    use super::{IdentityKind, attempts, combined, describe, parse_order};
    use crate::ciphertext::Identities;
    use std::path::PathBuf;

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
    fn the_combined_offer_holds_every_named_kind_and_the_first_ssh_key() {
        let path = scratch("combined", &format!("{SOFTWARE}\n{CARD}\n"));
        let ssh = vec![PathBuf::from("/a/id_ed25519"), PathBuf::from("/a/id_rsa")];
        let all = combined(&explicit(
            Some(path.clone()),
            ssh.clone(),
            IdentityKind::default_order(),
        ))
        .unwrap();
        let file_only = combined(&explicit(
            Some(path.clone()),
            ssh.clone(),
            vec![IdentityKind::File],
        ))
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            all.age.as_ref().unwrap().text.as_slice(),
            format!("{SOFTWARE}\n{CARD}\n").as_bytes()
        );
        assert_eq!(all.ssh.as_ref(), ssh.first());
        assert_eq!(all.gnupg.as_deref(), Some(std::path::Path::new("/keyring")));
        assert_eq!(
            file_only.age.as_ref().unwrap().text.as_slice(),
            format!("{SOFTWARE}\n").as_bytes()
        );
        assert!(file_only.ssh.is_none() && file_only.gnupg.is_none());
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
}
