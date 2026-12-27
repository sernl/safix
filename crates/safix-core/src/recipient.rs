//! What kind of recipient a public string is, and whether safix has been told
//! about it.
//!
//! A recipient is a public string, and nothing about it says whether anyone can
//! decrypt with it. What its shape does say is which program does the
//! decrypting: age itself for an X25519, hybrid or SSH recipient, `GnuPG` for a
//! PGP fingerprint, and an age plugin for every `age1<name>1…` recipient, which
//! age runs by the bare name `age-plugin-<name>` from `PATH`. A plugin is code
//! that runs with the operator's identity on every write to an audience naming
//! it, so the set of plugins a repository encrypts to is declared
//! (`flake.safix.agePlugins`, or `[age_plugins]` in `safix.toml`) rather than
//! discovered, and a plugin recipient whose name is not declared is refused.
//!
//! Tagged recipients (`age1tag1…`, `age1tagpq1…`) are a fourth case. They are
//! the public half of a P-256 key held in hardware, encrypted to by age itself
//! from 1.3.0 on, and decrypted by whichever hardware plugin holds the key. age
//! before 1.4.0 writes them as `p256tag` stanzas, whose tag is derived from the
//! recipient and so links every file written to one recipient; 1.4.0 writes
//! `p256tagv2`, which does not. safix writes to a tagged recipient only with a
//! tool that writes the second form natively, which [`TagSupport`] decides from
//! the version the tool reports.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The plugin safix knows without being told: `safix enroll` provisions its
/// cards, and every repository may name their recipients.
pub const BUILT_IN_PLUGIN: &str = "yubikey";

/// The type names age reserves for recipients it implements itself, which no
/// plugin can be declared under.
pub const RESERVED_TYPES: [&str; 3] = ["pq", "tag", "tagpq"];

/// The smallest RSA modulus age and sops encrypt to, in bits.
///
/// age refuses a smaller `ssh-rsa` recipient (`agessh.NewRSARecipient`, "RSA
/// key size is too small"), and sops parses SSH recipients with the same
/// package, so this is the floor of both.
pub const RSA_MINIMUM_BITS: usize = 2048;

/// The first age release that writes a tagged recipient as a `p256tagv2` or
/// `mlkem768p256tagv2` stanza.
pub const TAGGED_AGE_RELEASE: (u64, u64, u64) = (1, 4, 0);

/// The last sops release without native support for tagged recipients.
///
/// sops parses `age1tag1…` and `age1tagpq1…` itself from getsops/sops#2266,
/// merged after this release, with an age library that writes the second
/// stanza form. Up to and including this release, sops reaches a tagged
/// recipient only through an `age-plugin-tag` it finds on `PATH`, whose stanza
/// form is whatever that plugin's age release writes.
pub const LAST_SOPS_WITHOUT_TAGS: (u64, u64, u64) = (3, 13, 3);

/// The first release of each plugin known to decrypt the `p256tagv2` stanza
/// age 1.4.0 writes for a tagged recipient.
///
/// age-plugin-se gained it in 0.3.0, by its release notes; 0.2.1 reads
/// `p256tag` alone. age-plugin-tpm 1.0.1, the latest release, reads `p256tag`
/// and `tpm-ecc` alone, so it has no entry: no release of it decrypts what a
/// tagged write produces today.
pub const TAG_V2_PLUGIN_RELEASES: &[(&str, (u64, u64, u64))] = &[("se", (0, 3, 0))];

/// The first release of `plugin` known to decrypt `p256tagv2`, if any is.
#[must_use]
pub fn tag_v2_plugin_release(plugin: &str) -> Option<(u64, u64, u64)> {
    TAG_V2_PLUGIN_RELEASES
        .iter()
        .find(|(name, _)| *name == plugin)
        .map(|(_, release)| *release)
}

/// An SSH public key's algorithm, as far as age distinguishes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKey {
    /// `ssh-ed25519`.
    Ed25519,
    /// `ssh-rsa`, with the size of its modulus in bits.
    Rsa {
        /// The modulus size in bits.
        bits: usize,
    },
}

/// The kind of a recipient string, by its shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `age1` and a bech32 X25519 key.
    X25519,
    /// `age1pq1` and a bech32 hybrid X25519 + ML-KEM-768 key.
    Hybrid,
    /// An `ssh-ed25519` or `ssh-rsa` public key.
    Ssh(SshKey),
    /// `pgp:` and a full uppercase fingerprint.
    Pgp,
    /// `age1<name>1…`, encrypted to by `age-plugin-<name>`.
    Plugin(String),
    /// `age1tag1…` or `age1tagpq1…`, a hardware-held P-256 key.
    Tagged {
        /// Whether it is the post-quantum `age1tagpq1` form.
        hybrid: bool,
    },
}

impl Kind {
    /// Whether a file encrypted to this recipient by native age must have every
    /// other recipient post-quantum too.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        matches!(self, Self::Hybrid | Self::Tagged { hybrid: true })
    }
}

/// The type an `age1<type>1…` string names, and its bech32 body.
///
/// The type is everything between `age1` and the last `1`, because a bech32
/// body never holds a `1`; an X25519 recipient has none, so `None` for it.
fn typed(recipient: &str) -> Option<(&str, &str)> {
    let (kind, body) = recipient.strip_prefix("age1")?.rsplit_once('1')?;
    Some((kind, body))
}

/// Whether a plugin name is one age would run, in the lower case a recipient
/// spells it in.
///
/// age allows `[A-Za-z0-9+._-]` (`plugin.validPluginName`); a recipient is
/// lower case, so the upper-case letters can never reach one.
#[must_use]
pub fn valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+._-".contains(&byte)
        })
}

/// The kind of `recipient`, or nothing when it has none of the shapes safix
/// writes to.
///
/// Every age form is checked as bech32, checksum included, so a recipient with
/// a mistyped character is nothing rather than a plugin recipient of an odd
/// name. The SSH forms are parsed as the key blobs they carry.
#[must_use]
pub fn classify(recipient: &str) -> Option<Kind> {
    if recipient.chars().any(char::is_control) {
        return None;
    }
    if let Some(fingerprint) = recipient.strip_prefix("pgp:") {
        let hex = matches!(fingerprint.len(), 40 | 64)
            && fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte));
        return hex.then_some(Kind::Pgp);
    }
    if recipient.starts_with("ssh-") {
        return ssh_kind(recipient).map(Kind::Ssh);
    }
    if !recipient.starts_with("age1") || recipient != recipient.to_ascii_lowercase() {
        return None;
    }
    let (hrp, data) = crate::bech32::decode(recipient)?;
    match typed(recipient) {
        None => (hrp == "age" && data.len() == 32).then_some(Kind::X25519),
        Some(("pq", _)) => (data.len() == 1216).then_some(Kind::Hybrid),
        Some(("tag", _)) => (data.len() == 33).then_some(Kind::Tagged { hybrid: false }),
        Some(("tagpq", _)) => (data.len() == 1216 + 65).then_some(Kind::Tagged { hybrid: true }),
        Some((name, _)) => valid_plugin_name(name).then(|| Kind::Plugin(name.to_owned())),
    }
}

/// The algorithm of an `ssh-ed25519` or `ssh-rsa` public key line.
fn ssh_kind(recipient: &str) -> Option<SshKey> {
    if !crate::ciphertext::is_ssh_recipient(recipient) {
        return None;
    }
    match crate::openssh_key::public_line(recipient)? {
        crate::openssh_key::PublicKey::Ed25519(_) => Some(SshKey::Ed25519),
        crate::openssh_key::PublicKey::Rsa { n, .. } => Some(SshKey::Rsa {
            bits: modulus_bits(&n),
        }),
        crate::openssh_key::PublicKey::P256(_) => None,
    }
}

/// The size of an unsigned big-endian modulus with no leading zero byte.
fn modulus_bits(n: &[u8]) -> usize {
    let Some((top, rest)) = n.split_first() else {
        return 0;
    };
    let top = usize::try_from(u8::BITS.saturating_sub(top.leading_zeros())).unwrap_or(0);
    rest.len().saturating_mul(8).saturating_add(top)
}

/// One declared age plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Plugin {
    /// Whether decrypting with this plugin's identities needs a person present
    /// (a touch, a PIN, a fingerprint). Such a recipient cannot be a person's
    /// primary recipient or a machine's, because activation decrypts with
    /// nobody there.
    pub interactive: bool,
    /// The arguments `age-plugin-<name>` is run with to generate an identity
    /// on standard output, for `safix enroll --plugin`; `None` when the plugin
    /// declares none and an identity is supplied instead.
    pub generate: Option<Vec<String>>,
}

/// Every plugin a repository may encrypt to, by the name its recipients carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Plugins(pub BTreeMap<String, Plugin>);

impl Default for Plugins {
    fn default() -> Self {
        Self::built_in()
    }
}

impl Plugins {
    /// The set a repository that declares no plugin has: the card plugin alone.
    #[must_use]
    pub fn built_in() -> Self {
        Self(BTreeMap::from([(
            BUILT_IN_PLUGIN.to_owned(),
            Plugin {
                interactive: true,
                generate: None,
            },
        )]))
    }

    /// The declared plugin of this name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Plugin> {
        self.0.get(name)
    }

    /// The declared plugins and the card plugin, which no declaration can
    /// redefine.
    #[must_use]
    pub fn with_declared(declared: &BTreeMap<String, Plugin>) -> Self {
        let mut plugins = declared.clone();
        plugins.extend(Self::built_in().0);
        Self(plugins)
    }

    /// The plugins as the published attribute carries them.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Why a name cannot be declared as a plugin, or nothing when it can.
#[must_use]
pub fn undeclarable_plugin(name: &str) -> Option<&'static str> {
    if !valid_plugin_name(name) {
        Some("is not a plugin name age runs: lower-case letters, digits, +, ., _ and -")
    } else if RESERVED_TYPES.contains(&name) {
        Some("is a recipient type age implements itself, not a plugin")
    } else if name == BUILT_IN_PLUGIN {
        Some("is the card plugin, which is built in and cannot be redeclared")
    } else {
        None
    }
}

/// The key a recipient names, for telling two spellings of one key apart from
/// two keys: an SSH public key without its trailing comment, and any other
/// recipient as written.
pub(crate) fn identity(recipient: &str) -> String {
    if recipient.starts_with("ssh-") {
        let parts: Vec<&str> = recipient
            .split(' ')
            .filter(|part| !part.is_empty())
            .take(2)
            .collect();
        parts.join(" ")
    } else {
        recipient.to_owned()
    }
}

/// The type an `age1<type>1…` recipient names, by its shape alone.
///
/// What the declaration rules judge, here and in the nix resolver, which can
/// match a pattern but cannot verify a checksum: the type is everything between
/// `age1` and the last `1`, followed by at least one bech32 character and
/// nothing else.
#[must_use]
pub fn declared_type(recipient: &str) -> Option<&str> {
    let (kind, body) = typed(recipient)?;
    let bech32 = !body.is_empty()
        && body
            .bytes()
            .all(|byte| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&byte));
    (!kind.is_empty() && bech32).then_some(kind)
}

/// A rule a declared recipient breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclarationRule {
    /// It is a recipient of this plugin, which is not declared.
    Undeclared(String),
    /// It needs a person present, and is a primary recipient.
    InteractivePrimary,
}

/// The rule `recipient` breaks as declared, by its shape: a plugin recipient of
/// a plugin not in `plugins`, or a recipient that needs a person present
/// declared as a person's or machine's own.
#[must_use]
pub fn declaration_rule(
    recipient: &str,
    plugins: &Plugins,
    primary: bool,
) -> Option<DeclarationRule> {
    let interactive = match declared_type(recipient)? {
        "pq" => false,
        "tag" | "tagpq" => true,
        name => match plugins.get(name) {
            Some(plugin) => plugin.interactive,
            None => return Some(DeclarationRule::Undeclared(name.to_owned())),
        },
    };
    (interactive && primary).then_some(DeclarationRule::InteractivePrimary)
}

/// The role a recipient is offered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A person's or a machine's own recipient, which activation decrypts
    /// with, non-interactively.
    Primary,
    /// A further recipient of the same custody: a person's recovery
    /// recipients, or an organization's.
    Recovery,
}

/// Refuse a recipient safix cannot encrypt to in `role`.
///
/// # Errors
///
/// [`Error::BadRecipient`] for a string of no known shape,
/// [`Error::RecipientKindUndeclared`] for a plugin recipient whose plugin is
/// not declared, [`Error::HardwareRecipient`] for a recipient that needs a
/// person present offered as a primary one, and
/// [`Error::RsaRecipientTooSmall`] for an RSA key under
/// [`RSA_MINIMUM_BITS`].
pub fn refuse(recipient: &str, plugins: &Plugins, role: Role) -> Result<Kind> {
    let kind = classify(recipient).ok_or_else(|| Error::BadRecipient {
        recipient: recipient.to_owned(),
    })?;
    let interactive = match &kind {
        Kind::Plugin(name) => {
            plugins
                .get(name)
                .ok_or_else(|| Error::RecipientKindUndeclared {
                    recipient: recipient.to_owned(),
                    plugin: name.clone(),
                    declared: plugins.0.keys().cloned().collect(),
                })?
                .interactive
        }
        Kind::Tagged { .. } => true,
        Kind::Ssh(SshKey::Rsa { bits }) if *bits < RSA_MINIMUM_BITS => {
            return Err(Error::RsaRecipientTooSmall {
                recipient: recipient.to_owned(),
                bits: *bits,
            });
        }
        _ => false,
    };
    if interactive && role == Role::Primary {
        return Err(Error::HardwareRecipient {
            recipient: recipient.to_owned(),
        });
    }
    Ok(kind)
}

/// The identity line age uses for a plugin's identity that carries no data,
/// which is what `age -j <name>` passes: the plugin's default identity.
///
/// An identity file holding this line is how a tool with no `-j` (sops, and the
/// installer) reaches the same identity. Nothing for a name age would not run.
#[must_use]
pub fn default_identity(name: &str) -> Option<String> {
    if !valid_plugin_name(name) {
        return None;
    }
    crate::bech32::encode(&format!("age-plugin-{name}-"), &[])
        .map(|encoded| encoded.to_ascii_uppercase())
}

/// A version a tool reported, as the first `major.minor.patch` in its text.
#[must_use]
pub fn reported_version(text: &str) -> Option<(u64, u64, u64)> {
    text.split(|letter: char| !(letter.is_ascii_digit() || letter == '.'))
        .find_map(|word| {
            let mut parts = word.split('.');
            let major = parts.next()?.parse().ok()?;
            let minor = parts.next()?.parse().ok()?;
            let patch = parts.next()?.parse().ok()?;
            Some((major, minor, patch))
        })
}

/// Whether a tool writes tagged recipients in the stanza form safix accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagSupport {
    /// It does.
    Native,
    /// It does not, and this is the version it reported (empty when it
    /// reported none).
    Missing {
        /// What the tool reported.
        found: String,
    },
}

/// Whether the `age` that reported `report` writes tagged recipients as
/// `p256tagv2` stanzas.
#[must_use]
pub fn age_tag_support(report: &str) -> TagSupport {
    match reported_version(report) {
        Some(version) if version >= TAGGED_AGE_RELEASE => TagSupport::Native,
        found => TagSupport::Missing {
            found: found.map(format_version).unwrap_or_default(),
        },
    }
}

/// Whether the `sops` that reported `report` parses tagged recipients itself.
#[must_use]
pub fn sops_tag_support(report: &str) -> TagSupport {
    match reported_version(report) {
        Some(version) if version > LAST_SOPS_WITHOUT_TAGS => TagSupport::Native,
        found => TagSupport::Missing {
            found: found.map(format_version).unwrap_or_default(),
        },
    }
}

/// A version as `major.minor.patch`.
#[must_use]
pub fn format_version((major, minor, patch): (u64, u64, u64)) -> String {
    format!("{major}.{minor}.{patch}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const X25519: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    /// `age-plugin-tagtest`'s fixed classic recipient (age `v1.4.0`,
    /// `tag/internal/age-plugin-tagtest/plugin-tagtest.go`).
    const TAG: &str = "age1tag1qwe0kafsjrar4txm6heqnhpfuggzr0gvznz7fvygxrlq90u5mq2pysxtw6h";
    /// What `age-plugin-tpm --generate --tpm-recipient` printed against its
    /// simulator.
    const TPM: &str = "age1tpm1qf5yxkaf7c68ysyr5r9lsa4hmkwmk6n2swupsz450fgrehp3z9n7gtavyh8";

    fn declared(entries: &[(&str, bool)]) -> Plugins {
        let mut plugins = Plugins::built_in();
        for (name, interactive) in entries {
            plugins.0.insert(
                (*name).to_owned(),
                Plugin {
                    interactive: *interactive,
                    generate: None,
                },
            );
        }
        plugins
    }

    fn code(result: Result<Kind>) -> &'static str {
        result.expect_err("refused").code().as_str()
    }

    #[test]
    fn each_shape_is_named_by_its_kind() {
        assert_eq!(classify(X25519), Some(Kind::X25519));
        assert_eq!(classify(TAG), Some(Kind::Tagged { hybrid: false }));
        assert_eq!(classify(TPM), Some(Kind::Plugin("tpm".into())));
        assert_eq!(
            classify(crate::key_fixtures::RSA_PUB.trim_end()),
            Some(Kind::Ssh(SshKey::Rsa { bits: 2048 }))
        );
        assert_eq!(
            classify(&format!("pgp:{}", "A".repeat(40))),
            Some(Kind::Pgp)
        );
    }

    #[test]
    fn a_mistyped_character_is_no_kind_rather_than_an_odd_plugin() {
        let mistyped = TPM.replace("qf5y", "qf5x");
        assert_ne!(mistyped, TPM, "the edit changed nothing");
        assert_eq!(classify(&mistyped), None);
        assert_eq!(classify(&X25519.to_ascii_uppercase()), None);
        assert_eq!(classify("age1"), None);
    }

    #[test]
    fn a_plugin_name_with_a_hyphen_is_a_plugin() {
        let fido = crate::bech32::encode("age1fido2-hmac", &[7; 40]).expect("encodes");
        assert_eq!(classify(&fido), Some(Kind::Plugin("fido2-hmac".into())));
    }

    #[test]
    fn an_undeclared_plugin_is_refused_by_name_and_a_declared_one_is_not() {
        assert_eq!(
            code(refuse(TPM, &Plugins::built_in(), Role::Recovery)),
            "safix::recipient_kind_undeclared"
        );
        assert!(refuse(TPM, &declared(&[("tpm", false)]), Role::Primary).is_ok());
    }

    #[test]
    fn an_interactive_plugin_or_a_tagged_recipient_is_recovery_only() {
        let plugins = declared(&[("tpm", true)]);
        assert_eq!(
            code(refuse(TPM, &plugins, Role::Primary)),
            "safix::hardware_recipient"
        );
        assert!(refuse(TPM, &plugins, Role::Recovery).is_ok());
        assert_eq!(
            code(refuse(TAG, &plugins, Role::Primary)),
            "safix::hardware_recipient"
        );
        assert!(refuse(TAG, &plugins, Role::Recovery).is_ok());
    }

    #[test]
    fn an_rsa_key_under_the_floor_is_refused_with_its_size() {
        let refusal = refuse(
            crate::key_fixtures::RSA_1024_PUB,
            &Plugins::built_in(),
            Role::Primary,
        )
        .expect_err("refused");
        assert!(matches!(
            refusal,
            Error::RsaRecipientTooSmall { bits: 1024, .. }
        ));
        assert!(
            refuse(
                crate::key_fixtures::RSA_PUB.trim_end(),
                &Plugins::built_in(),
                Role::Primary
            )
            .is_ok()
        );
    }

    #[test]
    fn the_default_identity_carries_the_plugin_name_and_no_data() {
        let identity = default_identity("fido2-hmac").expect("a valid name encodes");
        assert!(
            identity.starts_with("AGE-PLUGIN-FIDO2-HMAC-1"),
            "{identity}"
        );
        assert_eq!(
            crate::bech32::decode(&identity),
            Some((String::from("age-plugin-fido2-hmac-"), Vec::new()))
        );
        assert_eq!(default_identity("Upper"), None);
    }

    #[test]
    fn age_writes_the_second_stanza_form_from_1_4_0() {
        assert_eq!(age_tag_support("v1.4.0"), TagSupport::Native);
        assert_eq!(age_tag_support("1.10.0"), TagSupport::Native);
        assert_eq!(
            age_tag_support("v1.3.2"),
            TagSupport::Missing {
                found: "1.3.2".into()
            }
        );
        assert_eq!(
            age_tag_support("(devel)"),
            TagSupport::Missing {
                found: String::new()
            }
        );
    }

    #[test]
    fn sops_after_3_13_3_parses_tagged_recipients_itself() {
        assert_eq!(
            sops_tag_support("sops 3.13.3"),
            TagSupport::Missing {
                found: "3.13.3".into()
            }
        );
        assert_eq!(
            sops_tag_support("sops 3.13.3 (latest)\n"),
            TagSupport::Missing {
                found: "3.13.3".into()
            }
        );
        assert_eq!(sops_tag_support("sops 3.13.4"), TagSupport::Native);
        assert_eq!(sops_tag_support("sops 3.14.0"), TagSupport::Native);
    }
}
