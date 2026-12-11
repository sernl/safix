//! A typed generator's options: which each type takes, their defaults, their
//! bounds, and the record the mint reads.
//!
//! The names, defaults and bounds are secretspec 0.22's wherever secretspec
//! states one, and safix's own where secretspec leaves a bound open
//! (`password.length`, `hex.bytes`, `base64.bytes`). The Nix resolver states
//! the same table in `modules/flake/safix/resolve.nix`, and the declaration-file
//! agreement check holds the two to each other.
//!
//! [`spec`] is the one reader: it refuses an option the type does not take, a
//! value of the wrong kind and a value out of bounds, and fills every default.
//! [`effective`] writes the result back as options, which is what the resolver
//! projects and what the definition digest covers, so a declaration that writes
//! a default out and one that leaves it implicit are the same declaration.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::model::{OptionValue, TypedKind};

/// A typed generator's options, by name.
pub(crate) type Options = BTreeMap<String, OptionValue>;

/// The password charsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Charset {
    /// `a`–`z`, `A`–`Z`, `0`–`9`.
    Alphanumeric,
    /// The printable ASCII characters other than the space, `!` to `~`.
    Ascii,
}

/// A key algorithm, for the types that offer a choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    /// Ed25519, and Curve25519 for an `OpenPGP` encryption subkey.
    Ed25519,
    /// ECDSA over P-256.
    P256,
    /// RSA of the record's size.
    Rsa(u32),
}

/// One subject alternative name of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum San {
    /// A DNS name.
    Dns(String),
    /// An IP address, as declared: checked to parse, and kept in the
    /// declared spelling so that the projection and the digest carry the
    /// text the operator wrote rather than a canonical form of it.
    Ip(String),
}

/// What one typed generator mints, with every default applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spec {
    /// `password`.
    Password {
        /// How many characters.
        length: usize,
        /// Which characters.
        charset: Charset,
    },
    /// `passphrase`.
    Passphrase {
        /// How many words.
        words: usize,
        /// What joins them.
        separator: String,
    },
    /// `mnemonic`.
    Mnemonic {
        /// How many words: 12, 15, 18, 21 or 24.
        words: usize,
    },
    /// `hex`.
    Hex {
        /// How many random bytes.
        bytes: usize,
    },
    /// `base64`.
    Base64 {
        /// How many random bytes.
        bytes: usize,
    },
    /// `uuid`.
    Uuid,
    /// `command`.
    Command {
        /// The command.
        command: String,
    },
    /// `rsa_private_key`.
    RsaPrivateKey {
        /// The modulus size.
        bits: u32,
    },
    /// `openpgp_private_key`.
    OpenpgpPrivateKey {
        /// The User ID bound to the key.
        user_id: String,
        /// `Ed25519` or `Rsa`.
        algorithm: Algorithm,
        /// Whether a signing subkey is made.
        sign: bool,
        /// Whether an encryption subkey is made.
        encrypt: bool,
    },
    /// `ssh_private_key`.
    SshPrivateKey {
        /// `Ed25519` or `Rsa`.
        algorithm: Algorithm,
        /// The comment, or none.
        comment: Option<String>,
    },
    /// `wireguard_private_key`.
    WireguardPrivateKey,
    /// `jwk_private_key`.
    JwkPrivateKey {
        /// Any of the three.
        algorithm: Algorithm,
        /// The key identifier, or none.
        kid: Option<String>,
    },
    /// `age_identity`.
    AgeIdentity {
        /// Whether the identity is hybrid post-quantum.
        hybrid: bool,
    },
    /// `x509_identity`.
    X509Identity {
        /// The subject alternative names, in the declared order.
        san: Vec<San>,
        /// Whether the certificate is for a server.
        server_auth: bool,
        /// Whether the certificate is for a client.
        client_auth: bool,
        /// The lifetime in days.
        days: u32,
    },
}

/// The roles a type writes beyond its primary value, in the order the
/// declarations reference lists them.
pub(crate) const fn roles(kind: TypedKind) -> &'static [&'static str] {
    match kind {
        TypedKind::WireguardPrivateKey
        | TypedKind::SshPrivateKey
        | TypedKind::RsaPrivateKey
        | TypedKind::JwkPrivateKey => &["public"],
        TypedKind::AgeIdentity => &["recipient"],
        TypedKind::OpenpgpPrivateKey => &["public", "fingerprint"],
        TypedKind::X509Identity => &["certificate", "private_key"],
        TypedKind::Password
        | TypedKind::Passphrase
        | TypedKind::Mnemonic
        | TypedKind::Hex
        | TypedKind::Base64
        | TypedKind::Uuid
        | TypedKind::Command => &[],
    }
}

/// Whether a role holds private material and so may not be published.
pub(crate) fn is_private_role(role: &str) -> bool {
    role == "private_key"
}

/// The nixpkgs tools the fragment safix ships for a type needs, which both
/// resolvers project in place of the authored ones; `None` for a type that runs
/// no fragment of safix's.
pub(crate) const fn runtime_inputs_of(kind: TypedKind) -> Option<&'static [&'static str]> {
    match kind {
        TypedKind::X509Identity => Some(&["openssl", "coreutils"]),
        _ => None,
    }
}

/// The options a type takes.
pub(crate) const fn accepted(kind: TypedKind) -> &'static [&'static str] {
    match kind {
        TypedKind::Password => &["length", "charset"],
        TypedKind::Passphrase => &["words", "separator"],
        TypedKind::Mnemonic => &["algorithm", "words", "language"],
        TypedKind::Hex | TypedKind::Base64 => &["bytes"],
        TypedKind::Uuid | TypedKind::WireguardPrivateKey => &[],
        TypedKind::Command => &["command"],
        TypedKind::RsaPrivateKey => &["bits"],
        TypedKind::OpenpgpPrivateKey => &["user_id", "algorithm", "bits", "capabilities"],
        TypedKind::SshPrivateKey => &["algorithm", "bits", "comment"],
        TypedKind::JwkPrivateKey => &["algorithm", "bits", "kid"],
        TypedKind::AgeIdentity => &["hybrid"],
        TypedKind::X509Identity => &["san", "usages", "valid_for", "issuer", "algorithm"],
    }
}

/// The options one type's declaration is read through.
struct Reader<'a> {
    kind: TypedKind,
    declared: &'a Options,
}

impl Reader<'_> {
    fn string(&self, name: &str) -> Result<Option<&str>, String> {
        match self.declared.get(name) {
            None => Ok(None),
            Some(OptionValue::Str(value)) => Ok(Some(value)),
            Some(_) => Err(format!("{}.{name} must be a string", self.kind.as_str())),
        }
    }

    fn integer(&self, name: &str) -> Result<Option<i64>, String> {
        match self.declared.get(name) {
            None => Ok(None),
            Some(OptionValue::Int(value)) => Ok(Some(*value)),
            Some(_) => Err(format!(
                "{}.{name} must be a whole number",
                self.kind.as_str()
            )),
        }
    }

    fn boolean(&self, name: &str) -> Result<Option<bool>, String> {
        match self.declared.get(name) {
            None => Ok(None),
            Some(OptionValue::Bool(value)) => Ok(Some(*value)),
            Some(_) => Err(format!(
                "{}.{name} must be true or false",
                self.kind.as_str()
            )),
        }
    }

    fn list(&self, name: &str) -> Result<Option<&[String]>, String> {
        match self.declared.get(name) {
            None => Ok(None),
            Some(OptionValue::List(value)) => Ok(Some(value)),
            Some(_) => Err(format!(
                "{}.{name} must be a list of strings",
                self.kind.as_str()
            )),
        }
    }

    /// A whole number in `low..=high`, or `default` when absent.
    fn bounded(&self, name: &str, default: i64, low: i64, high: i64) -> Result<i64, String> {
        let value = self.integer(name)?.unwrap_or(default);
        if (low..=high).contains(&value) {
            Ok(value)
        } else {
            Err(format!(
                "{}.{name} must be from {low} to {high}; {value} is outside that bound",
                self.kind.as_str()
            ))
        }
    }

    /// One of `allowed`, or `default` when absent.
    fn one_of<'s>(
        &'s self,
        name: &str,
        default: &'s str,
        allowed: &[&str],
    ) -> Result<&'s str, String> {
        let value = self.string(name)?.unwrap_or(default);
        if allowed.contains(&value) {
            Ok(value)
        } else {
            Err(format!(
                "{}.{name} must be one of {}; '{value}' is not",
                self.kind.as_str(),
                allowed.join(", ")
            ))
        }
    }

    /// A string with no control characters, non-empty when `required`.
    fn label(&self, name: &str, required: bool) -> Result<Option<String>, String> {
        let Some(value) = self.string(name)? else {
            return if required {
                Err(format!("{} requires {name}", self.kind.as_str()))
            } else {
                Ok(None)
            };
        };
        // ASCII control characters only, which is what `[[:cntrl:]]` matches
        // in the Nix resolver: a C1 character refused by one resolver and
        // accepted by the other would let the two disagree on one file.
        if value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(format!(
                "{}.{name} may not contain control characters",
                self.kind.as_str()
            ));
        }
        if required && blank(value) {
            return Err(format!("{}.{name} may not be empty", self.kind.as_str()));
        }
        Ok(Some(value.to_owned()))
    }

    /// RSA bits: only with `algorithm = "rsa"`, from 2048 to 8192.
    fn rsa_bits(&self, rsa: bool, default: i64) -> Result<u32, String> {
        if !rsa && self.declared.contains_key("bits") {
            return Err(format!(
                "{}.bits is valid only with algorithm = \"rsa\"",
                self.kind.as_str()
            ));
        }
        let bits = self.bounded("bits", default, 2048, 8192)?;
        u32::try_from(bits).map_err(|_| format!("{}.bits is out of range", self.kind.as_str()))
    }
}

/// Whether a text is empty or only whitespace as the Nix resolver's
/// `[[:space:]]` reads it — ASCII space, tab, newline, vertical tab, form feed
/// and carriage return — so both resolvers judge one declaration alike.
fn blank(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_whitespace() || byte == 0x0b)
}

fn to_usize(value: i64) -> usize {
    usize::try_from(value).unwrap_or(0)
}

/// Read a declaration's options into what it mints.
///
/// # Errors
///
/// A sentence naming the type, the option and the rule it broke.
pub(crate) fn spec(kind: TypedKind, declared: &Options) -> Result<Spec, String> {
    let allowed = accepted(kind);
    if let Some(unknown) = declared
        .keys()
        .find(|name| !allowed.contains(&name.as_str()))
    {
        return Err(format!(
            "{} takes no option '{unknown}'; it takes {}",
            kind.as_str(),
            if allowed.is_empty() {
                "none".to_owned()
            } else {
                allowed.join(", ")
            }
        ));
    }
    let read = Reader { kind, declared };
    Ok(match kind {
        TypedKind::Password => Spec::Password {
            length: to_usize(read.bounded("length", 32, 1, 4096)?),
            charset: match read.one_of("charset", "alphanumeric", &["alphanumeric", "ascii"])? {
                "ascii" => Charset::Ascii,
                _ => Charset::Alphanumeric,
            },
        },
        TypedKind::Passphrase => {
            let separator = read
                .label("separator", false)?
                .unwrap_or_else(|| "-".to_owned());
            if separator.is_empty() {
                return Err("passphrase.separator may not be empty".to_owned());
            }
            Spec::Passphrase {
                words: to_usize(read.bounded("words", 7, 6, 32)?),
                separator,
            }
        }
        TypedKind::Mnemonic => {
            read.one_of("algorithm", "bip39", &["bip39"])?;
            read.one_of("language", "english", &["english"])?;
            let words = read.integer("words")?.unwrap_or(24);
            if ![12, 15, 18, 21, 24].contains(&words) {
                return Err(format!(
                    "mnemonic.words must be one of 12, 15, 18, 21 or 24; {words} is not"
                ));
            }
            Spec::Mnemonic {
                words: to_usize(words),
            }
        }
        TypedKind::Hex => Spec::Hex {
            bytes: to_usize(read.bounded("bytes", 32, 1, 4096)?),
        },
        TypedKind::Base64 => Spec::Base64 {
            bytes: to_usize(read.bounded("bytes", 32, 1, 4096)?),
        },
        TypedKind::Uuid => Spec::Uuid,
        TypedKind::WireguardPrivateKey => Spec::WireguardPrivateKey,
        TypedKind::Command => {
            let command = read
                .string("command")?
                .ok_or_else(|| "command requires command".to_owned())?;
            if blank(command) {
                return Err("command.command may not be empty".to_owned());
            }
            Spec::Command {
                command: command.to_owned(),
            }
        }
        TypedKind::RsaPrivateKey => Spec::RsaPrivateKey {
            bits: read.rsa_bits(true, 2048)?,
        },
        TypedKind::OpenpgpPrivateKey => openpgp(&read)?,
        TypedKind::SshPrivateKey => {
            let rsa = read.one_of("algorithm", "ed25519", &["ed25519", "rsa"])? == "rsa";
            let bits = read.rsa_bits(rsa, 3072)?;
            Spec::SshPrivateKey {
                algorithm: if rsa {
                    Algorithm::Rsa(bits)
                } else {
                    Algorithm::Ed25519
                },
                comment: read.label("comment", false)?,
            }
        }
        TypedKind::JwkPrivateKey => jwk(&read)?,
        TypedKind::AgeIdentity => Spec::AgeIdentity {
            hybrid: read.boolean("hybrid")?.unwrap_or(false),
        },
        TypedKind::X509Identity => x509(&read)?,
    })
}

fn openpgp(read: &Reader<'_>) -> Result<Spec, String> {
    let user_id = read
        .label("user_id", true)?
        .ok_or_else(|| "openpgp_private_key requires user_id".to_owned())?;
    let rsa = read.one_of("algorithm", "ed25519", &["ed25519", "rsa"])? == "rsa";
    let bits = read.rsa_bits(rsa, 3072)?;
    let (sign, encrypt) = match read.list("capabilities")? {
        None => (true, true),
        Some(list) => subset(read.kind, "capabilities", list, &["sign", "encrypt"])?,
    };
    Ok(Spec::OpenpgpPrivateKey {
        user_id,
        algorithm: if rsa {
            Algorithm::Rsa(bits)
        } else {
            Algorithm::Ed25519
        },
        sign,
        encrypt,
    })
}

fn jwk(read: &Reader<'_>) -> Result<Spec, String> {
    let algorithm = read.one_of("algorithm", "ed25519", &["ed25519", "p256", "rsa"])?;
    let bits = read.rsa_bits(algorithm == "rsa", 3072)?;
    let key_id = read.label("kid", false)?;
    if key_id.as_deref().is_some_and(blank) {
        return Err("jwk_private_key.kid may not be empty".to_owned());
    }
    Ok(Spec::JwkPrivateKey {
        algorithm: match algorithm {
            "p256" => Algorithm::P256,
            "rsa" => Algorithm::Rsa(bits),
            _ => Algorithm::Ed25519,
        },
        kid: key_id,
    })
}

fn x509(read: &Reader<'_>) -> Result<Spec, String> {
    read.one_of("issuer", "self_signed", &["self_signed"])?;
    read.one_of("algorithm", "p256", &["p256"])?;
    let declared_san = read
        .list("san")?
        .ok_or_else(|| "x509_identity requires san".to_owned())?;
    if declared_san.is_empty() {
        return Err("x509_identity.san may not be empty".to_owned());
    }
    let san = declared_san
        .iter()
        .map(|entry| parse_san(entry))
        .collect::<Result<Vec<San>, String>>()?;
    let (server_auth, client_auth) = match read.list("usages")? {
        None => (true, false),
        Some(list) => subset(read.kind, "usages", list, &["server_auth", "client_auth"])?,
    };
    Ok(Spec::X509Identity {
        san,
        server_auth,
        client_auth,
        days: valid_days(read.string("valid_for")?.unwrap_or("30d"))?,
    })
}

/// A non-empty, duplicate-free subset of a two-member vocabulary, as two flags.
fn subset(
    kind: TypedKind,
    name: &str,
    list: &[String],
    vocabulary: &[&str; 2],
) -> Result<(bool, bool), String> {
    if list.is_empty() {
        return Err(format!("{}.{name} may not be empty", kind.as_str()));
    }
    let [first, second] = vocabulary;
    let mut seen = (false, false);
    for item in list {
        let slot = if item == first {
            &mut seen.0
        } else if item == second {
            &mut seen.1
        } else {
            return Err(format!(
                "{}.{name} may hold only {first} and {second}; '{item}' is neither",
                kind.as_str()
            ));
        };
        if *slot {
            return Err(format!("{}.{name} names '{item}' twice", kind.as_str()));
        }
        *slot = true;
    }
    Ok(seen)
}

/// `dns:<name>` or `ip:<address>`.
fn parse_san(entry: &str) -> Result<San, String> {
    if let Some(name) = entry.strip_prefix("dns:") {
        let labels_ok = !name.is_empty()
            && name.len() <= 253
            && name
                .strip_prefix("*.")
                .unwrap_or(name)
                .split('.')
                .all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                });
        if labels_ok {
            return Ok(San::Dns(name.to_owned()));
        }
        return Err(format!(
            "x509_identity.san entry '{entry}' is not a DNS name"
        ));
    }
    if let Some(address) = entry.strip_prefix("ip:") {
        return address
            .parse::<IpAddr>()
            .map(|_| San::Ip(address.to_owned()))
            .map_err(|_| format!("x509_identity.san entry '{entry}' is not an IP address"));
    }
    Err(format!(
        "x509_identity.san entry '{entry}' must be written dns:<name> or ip:<address>"
    ))
}

/// `<n>d` with `n` from 1 to 200.
fn valid_days(text: &str) -> Result<u32, String> {
    text.strip_suffix('d')
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u32>().ok())
        .filter(|days| (1..=200).contains(days))
        .ok_or_else(|| {
            format!("x509_identity.valid_for must be whole days from 1d to 200d; '{text}' is not")
        })
}

fn text(value: &str) -> OptionValue {
    OptionValue::Str(value.to_owned())
}

fn number(value: impl TryInto<i64>) -> OptionValue {
    OptionValue::Int(value.try_into().unwrap_or(0))
}

fn flags(first: (bool, &str), second: (bool, &str)) -> OptionValue {
    OptionValue::List(
        [first, second]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, name)| name.to_owned())
            .collect(),
    )
}

impl Spec {
    /// The options this record is read from, every default written out and
    /// every list in its canonical order.
    pub(crate) fn options(&self) -> Options {
        let mut out = Options::new();
        let mut put = |name: &str, value: OptionValue| {
            out.insert(name.to_owned(), value);
        };
        match self {
            Self::Password { length, charset } => {
                put("length", number(*length));
                put(
                    "charset",
                    text(match charset {
                        Charset::Alphanumeric => "alphanumeric",
                        Charset::Ascii => "ascii",
                    }),
                );
            }
            Self::Passphrase { words, separator } => {
                put("words", number(*words));
                put("separator", text(separator));
            }
            Self::Mnemonic { words } => {
                put("algorithm", text("bip39"));
                put("words", number(*words));
                put("language", text("english"));
            }
            Self::Hex { bytes } | Self::Base64 { bytes } => put("bytes", number(*bytes)),
            Self::Uuid | Self::WireguardPrivateKey => {}
            Self::Command { command } => put("command", text(command)),
            Self::RsaPrivateKey { bits } => put("bits", number(*bits)),
            Self::OpenpgpPrivateKey {
                user_id,
                algorithm,
                sign,
                encrypt,
            } => {
                put("user_id", text(user_id));
                algorithm_options(*algorithm, &mut put);
                put(
                    "capabilities",
                    flags((*sign, "sign"), (*encrypt, "encrypt")),
                );
            }
            Self::SshPrivateKey { algorithm, comment } => {
                algorithm_options(*algorithm, &mut put);
                if let Some(comment) = comment {
                    put("comment", text(comment));
                }
            }
            Self::JwkPrivateKey { algorithm, kid } => {
                algorithm_options(*algorithm, &mut put);
                if let Some(kid) = kid {
                    put("kid", text(kid));
                }
            }
            Self::AgeIdentity { hybrid } => put("hybrid", OptionValue::Bool(*hybrid)),
            Self::X509Identity {
                san,
                server_auth,
                client_auth,
                days,
            } => {
                put(
                    "san",
                    OptionValue::List(
                        san.iter()
                            .map(|entry| match entry {
                                San::Dns(name) => format!("dns:{name}"),
                                San::Ip(address) => format!("ip:{address}"),
                            })
                            .collect(),
                    ),
                );
                put(
                    "usages",
                    flags((*server_auth, "server_auth"), (*client_auth, "client_auth")),
                );
                put("valid_for", text(&format!("{days}d")));
                put("issuer", text("self_signed"));
                put("algorithm", text("p256"));
            }
        }
        out
    }
}

fn algorithm_options(algorithm: Algorithm, put: &mut impl FnMut(&str, OptionValue)) {
    match algorithm {
        Algorithm::Ed25519 => put("algorithm", text("ed25519")),
        Algorithm::P256 => put("algorithm", text("p256")),
        Algorithm::Rsa(bits) => {
            put("algorithm", text("rsa"));
            put("bits", number(bits));
        }
    }
}

/// A declaration's options with every default written out.
///
/// # Errors
///
/// As [`spec`].
pub(crate) fn effective(kind: TypedKind, declared: &Options) -> Result<Options, String> {
    spec(kind, declared).map(|spec| spec.options())
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Charset, Options, San, Spec, effective, spec};
    use crate::model::{OptionValue, TypedKind};

    fn options(pairs: &[(&str, OptionValue)]) -> Options {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    }

    fn s(value: &str) -> OptionValue {
        OptionValue::Str(value.to_owned())
    }

    fn list(values: &[&str]) -> OptionValue {
        OptionValue::List(values.iter().map(|value| (*value).to_owned()).collect())
    }

    #[test]
    fn every_type_has_secretspecs_defaults() {
        let none = Options::new();
        assert_eq!(
            spec(TypedKind::Password, &none).unwrap(),
            Spec::Password {
                length: 32,
                charset: Charset::Alphanumeric
            }
        );
        assert_eq!(
            spec(TypedKind::Passphrase, &none).unwrap(),
            Spec::Passphrase {
                words: 7,
                separator: "-".into()
            }
        );
        assert_eq!(
            spec(TypedKind::Mnemonic, &none).unwrap(),
            Spec::Mnemonic { words: 24 }
        );
        assert_eq!(
            spec(TypedKind::Hex, &none).unwrap(),
            Spec::Hex { bytes: 32 }
        );
        assert_eq!(
            spec(TypedKind::Base64, &none).unwrap(),
            Spec::Base64 { bytes: 32 }
        );
        assert_eq!(spec(TypedKind::Uuid, &none).unwrap(), Spec::Uuid);
        assert_eq!(
            spec(TypedKind::RsaPrivateKey, &none).unwrap(),
            Spec::RsaPrivateKey { bits: 2048 }
        );
        assert_eq!(
            spec(TypedKind::SshPrivateKey, &none).unwrap(),
            Spec::SshPrivateKey {
                algorithm: Algorithm::Ed25519,
                comment: None
            }
        );
        assert_eq!(
            spec(TypedKind::JwkPrivateKey, &none).unwrap(),
            Spec::JwkPrivateKey {
                algorithm: Algorithm::Ed25519,
                kid: None
            }
        );
        assert_eq!(
            spec(TypedKind::AgeIdentity, &none).unwrap(),
            Spec::AgeIdentity { hybrid: false }
        );
        assert_eq!(
            spec(TypedKind::WireguardPrivateKey, &none).unwrap(),
            Spec::WireguardPrivateKey
        );
        assert!(spec(TypedKind::Command, &none).is_err());
        assert!(spec(TypedKind::OpenpgpPrivateKey, &none).is_err());
        assert!(spec(TypedKind::X509Identity, &none).is_err());
        assert_eq!(
            spec(
                TypedKind::OpenpgpPrivateKey,
                &options(&[("user_id", s("Bot <bot@example.org>"))])
            )
            .unwrap(),
            Spec::OpenpgpPrivateKey {
                user_id: "Bot <bot@example.org>".into(),
                algorithm: Algorithm::Ed25519,
                sign: true,
                encrypt: true
            }
        );
        assert_eq!(
            spec(
                TypedKind::X509Identity,
                &options(&[("san", list(&["dns:localhost", "ip:127.0.0.1"]))])
            )
            .unwrap(),
            Spec::X509Identity {
                san: vec![San::Dns("localhost".into()), San::Ip("127.0.0.1".into())],
                server_auth: true,
                client_auth: false,
                days: 30
            }
        );
    }

    #[test]
    fn an_option_the_type_does_not_take_is_refused() {
        let error = spec(
            TypedKind::Uuid,
            &options(&[("length", OptionValue::Int(3))]),
        )
        .unwrap_err();
        assert!(error.contains("length"), "{error}");
    }

    #[test]
    fn bounds_are_refused_not_clamped() {
        let error = spec(
            TypedKind::Passphrase,
            &options(&[("words", OptionValue::Int(5))]),
        )
        .unwrap_err();
        assert!(error.contains("from 6 to 32"), "{error}");
        assert!(
            spec(
                TypedKind::Password,
                &options(&[("length", OptionValue::Int(4097))])
            )
            .is_err()
        );
        assert!(spec(TypedKind::Hex, &options(&[("bytes", OptionValue::Int(0))])).is_err());
        assert!(
            spec(
                TypedKind::RsaPrivateKey,
                &options(&[("bits", OptionValue::Int(1024))])
            )
            .is_err()
        );
        assert!(
            spec(
                TypedKind::Mnemonic,
                &options(&[("words", OptionValue::Int(13))])
            )
            .is_err()
        );
        assert!(
            spec(
                TypedKind::X509Identity,
                &options(&[("san", list(&["dns:a"])), ("valid_for", s("201d"))])
            )
            .is_err()
        );
    }

    #[test]
    fn bits_only_with_rsa() {
        assert!(
            spec(
                TypedKind::SshPrivateKey,
                &options(&[("bits", OptionValue::Int(4096))])
            )
            .is_err()
        );
        assert_eq!(
            spec(
                TypedKind::SshPrivateKey,
                &options(&[("algorithm", s("rsa")), ("bits", OptionValue::Int(4096))])
            )
            .unwrap(),
            Spec::SshPrivateKey {
                algorithm: Algorithm::Rsa(4096),
                comment: None
            }
        );
    }

    #[test]
    fn a_san_cannot_carry_a_separator() {
        assert!(
            spec(
                TypedKind::X509Identity,
                &options(&[("san", list(&["dns:a,DNS:b"]))])
            )
            .is_err()
        );
        assert!(
            spec(
                TypedKind::X509Identity,
                &options(&[("san", list(&["email:a@b"]))])
            )
            .is_err()
        );
    }

    #[test]
    fn capabilities_are_a_non_empty_unique_subset() {
        let kind = TypedKind::OpenpgpPrivateKey;
        let base = ("user_id", s("Bot"));
        assert!(spec(kind, &options(&[base.clone(), ("capabilities", list(&[]))])).is_err());
        assert!(
            spec(
                kind,
                &options(&[base.clone(), ("capabilities", list(&["sign", "sign"]))])
            )
            .is_err()
        );
        assert!(
            spec(
                kind,
                &options(&[base, ("capabilities", list(&["certify"]))])
            )
            .is_err()
        );
    }

    #[test]
    fn writing_a_default_out_is_the_same_declaration() {
        for kind in TypedKind::ALL {
            let Ok(implicit) = effective(kind, &Options::new()) else {
                continue;
            };
            assert_eq!(
                effective(kind, &implicit).unwrap(),
                implicit,
                "{}",
                kind.as_str()
            );
        }
        let reordered = options(&[
            ("user_id", s("Bot")),
            ("capabilities", list(&["encrypt", "sign"])),
        ]);
        let canonical = options(&[("user_id", s("Bot"))]);
        assert_eq!(
            effective(TypedKind::OpenpgpPrivateKey, &reordered).unwrap(),
            effective(TypedKind::OpenpgpPrivateKey, &canonical).unwrap()
        );
    }

    /// The two text rules read characters as the Nix resolver's POSIX classes
    /// do: ASCII controls are refused, a C1 control and a no-break space are
    /// ordinary characters, and vertical tab counts as whitespace.
    #[test]
    fn text_rules_match_the_nix_resolver() {
        let user = |id: &str| options(&[("user_id", s(id))]);
        assert!(spec(TypedKind::OpenpgpPrivateKey, &user("Bot\u{7}")).is_err());
        assert!(spec(TypedKind::OpenpgpPrivateKey, &user("Bot\u{85}")).is_ok());
        assert!(spec(TypedKind::OpenpgpPrivateKey, &user("\u{a0}")).is_ok());
        let command = options(&[("command", s(" \u{b}\t"))]);
        assert!(spec(TypedKind::Command, &command).is_err());
    }
}
