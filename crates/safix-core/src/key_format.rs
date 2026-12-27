//! Certificates and keys delivered in the encoding a program reads: PEM or DER,
//! and one part of a PEM chain.
//!
//! Only the encoding changes. A block's DER bytes are carried over unread
//! beyond their outer structure, so a PKCS#1 key stays PKCS#1 and is refused
//! where PKCS#8 was asked for, and nothing encrypted is opened.
//!
//! What is verified about each block delivered is structural: its label is the
//! one the declared type delivers, its body is strict base64, and its bytes are
//! one DER SEQUENCE of exactly the declared length whose leading elements are
//! those of a certificate or of a PKCS#8 key. No signature, name or validity
//! is read, and a chain's certificates keep the order they are stored in.
//!
//! A refusal names what was found from a fixed list. A PEM label is part of the
//! stored value, so an unknown one is described and never repeated.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::base64;
use crate::der::Der;
use crate::error::{Error, Result};
use crate::secret::Secret;

/// What a conversion delivers, by the name a declaration's `type` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum KeyType {
    /// The leaf: the first certificate stored.
    #[serde(rename = "x509_certificate")]
    Certificate,
    /// Every certificate stored, in order.
    #[serde(rename = "x509_certificate_chain")]
    CertificateChain,
    /// Every certificate stored after the first, in order.
    #[serde(rename = "x509_issuer_chain")]
    IssuerChain,
    /// The one private key stored, which must be PKCS#8 already.
    #[serde(rename = "pkcs8_private_key")]
    Pkcs8PrivateKey,
}

impl KeyType {
    /// Every type, in the order the reference lists them.
    pub const ALL: [Self; 4] = [
        Self::Certificate,
        Self::CertificateChain,
        Self::IssuerChain,
        Self::Pkcs8PrivateKey,
    ];

    /// The name a declaration carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "x509_certificate",
            Self::CertificateChain => "x509_certificate_chain",
            Self::IssuerChain => "x509_issuer_chain",
            Self::Pkcs8PrivateKey => "pkcs8_private_key",
        }
    }

    /// The type of this name, if there is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// Whether it is one block, which DER can carry; a chain is PEM alone.
    #[must_use]
    pub const fn has_der(self) -> bool {
        matches!(self, Self::Certificate | Self::Pkcs8PrivateKey)
    }

    /// The PEM label of what it delivers.
    const fn label(self) -> &'static str {
        match self {
            Self::Certificate | Self::CertificateChain | Self::IssuerChain => "CERTIFICATE",
            Self::Pkcs8PrivateKey => "PRIVATE KEY",
        }
    }
}

/// How a converted value is written, by the name a declaration's `format`
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub enum KeyEncoding {
    /// Text armour, 64 columns, each line ended by LF.
    #[default]
    #[serde(rename = "pem")]
    Pem,
    /// The bytes themselves.
    #[serde(rename = "der")]
    Der,
}

impl KeyEncoding {
    /// The name a declaration carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Der => "der",
        }
    }

    /// The encoding of this name, if there is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Pem, Self::Der]
            .into_iter()
            .find(|encoding| encoding.as_str() == name)
    }
}

/// What a value turned out to hold, read off a PEM label or off the outer
/// structure of its DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyMaterial {
    /// `CERTIFICATE`.
    Certificate,
    /// `TRUSTED CERTIFICATE`, which carries trust settings after the
    /// certificate.
    TrustedCertificate,
    /// `CERTIFICATE REQUEST`.
    CertificateRequest,
    /// `X509 CRL`.
    RevocationList,
    /// `PRIVATE KEY`.
    Pkcs8,
    /// `ENCRYPTED PRIVATE KEY`.
    EncryptedPkcs8,
    /// `RSA PRIVATE KEY`.
    Pkcs1,
    /// `EC PRIVATE KEY`.
    Sec1,
    /// `DSA PRIVATE KEY`.
    Dsa,
    /// `OPENSSH PRIVATE KEY`.
    OpenSsh,
    /// Any other label ending in `PRIVATE KEY`.
    OtherPrivateKey,
    /// `PUBLIC KEY` and `RSA PUBLIC KEY`.
    PublicKey,
    /// `EC PARAMETERS`, `DH PARAMETERS`, `X9.42 DH PARAMETERS` and `DSA
    /// PARAMETERS`.
    Parameters,
    /// `PKCS7` and `CMS`.
    Pkcs7,
    /// A PKCS#12 archive, which has no PEM label.
    Pkcs12,
    /// A PEM block of any other label.
    OtherBlock,
    /// A DER SEQUENCE of any other structure.
    OtherDer,
}

impl KeyMaterial {
    fn of_label(label: &[u8]) -> Self {
        match label {
            b"CERTIFICATE" => Self::Certificate,
            b"TRUSTED CERTIFICATE" => Self::TrustedCertificate,
            b"CERTIFICATE REQUEST" | b"NEW CERTIFICATE REQUEST" => Self::CertificateRequest,
            b"X509 CRL" => Self::RevocationList,
            b"PRIVATE KEY" => Self::Pkcs8,
            b"ENCRYPTED PRIVATE KEY" => Self::EncryptedPkcs8,
            b"RSA PRIVATE KEY" => Self::Pkcs1,
            b"EC PRIVATE KEY" => Self::Sec1,
            b"DSA PRIVATE KEY" => Self::Dsa,
            b"OPENSSH PRIVATE KEY" => Self::OpenSsh,
            b"PUBLIC KEY" | b"RSA PUBLIC KEY" => Self::PublicKey,
            b"EC PARAMETERS" | b"DH PARAMETERS" | b"X9.42 DH PARAMETERS" | b"DSA PARAMETERS" => {
                Self::Parameters
            }
            b"PKCS7" | b"CMS" => Self::Pkcs7,
            other if other.ends_with(b"PRIVATE KEY") => Self::OtherPrivateKey,
            _ => Self::OtherBlock,
        }
    }

    /// What these bytes are, by the tags of their outer elements, or `None`
    /// when they are not one complete DER SEQUENCE.
    fn of_der(der: &[u8]) -> Option<Self> {
        const INTEGER: u8 = 0x02;
        const BIT_STRING: u8 = 0x03;
        const OCTET_STRING: u8 = 0x04;
        const SEQUENCE: u8 = 0x30;
        let elements = elements_of(der)?;
        let tags: Vec<u8> = elements.iter().map(|(tag, _)| *tag).collect();
        let first = elements.first().map_or(&[][..], |(_, content)| content);
        Some(match tags.as_slice() {
            [SEQUENCE, SEQUENCE, BIT_STRING] if is_certificate_body(first) => Self::Certificate,
            [SEQUENCE, OCTET_STRING] => Self::EncryptedPkcs8,
            [INTEGER, SEQUENCE, OCTET_STRING, rest @ ..]
                if matches!(first, [0 | 1])
                    && matches!(rest, [] | [0xA0 | 0x81 | 0xA1] | [0xA0, 0x81 | 0xA1]) =>
            {
                Self::Pkcs8
            }
            [INTEGER, SEQUENCE] | [INTEGER, SEQUENCE, SEQUENCE] if first == [3] => Self::Pkcs12,
            [INTEGER, OCTET_STRING, ..] => Self::Sec1,
            [INTEGER, INTEGER, INTEGER, INTEGER, INTEGER, INTEGER] => Self::Dsa,
            [
                INTEGER,
                INTEGER,
                INTEGER,
                INTEGER,
                INTEGER,
                INTEGER,
                INTEGER,
                ..,
            ] => Self::Pkcs1,
            _ => Self::OtherDer,
        })
    }

    const fn is_private_key(self) -> bool {
        matches!(
            self,
            Self::Pkcs8
                | Self::EncryptedPkcs8
                | Self::Pkcs1
                | Self::Sec1
                | Self::Dsa
                | Self::OpenSsh
                | Self::OtherPrivateKey
        )
    }

    const fn described(self) -> &'static str {
        match self {
            Self::Certificate => "a certificate",
            Self::TrustedCertificate => "a certificate with trust settings (TRUSTED CERTIFICATE)",
            Self::CertificateRequest => "a certificate request",
            Self::RevocationList => "a certificate revocation list",
            Self::Pkcs8 => "a PKCS#8 private key",
            Self::EncryptedPkcs8 => "an encrypted PKCS#8 private key",
            Self::Pkcs1 => "an RSA private key in PKCS#1 form",
            Self::Sec1 => "an EC private key in SEC 1 form",
            Self::Dsa => "a DSA private key in its traditional form",
            Self::OpenSsh => "a private key in OpenSSH form",
            Self::OtherPrivateKey => "a private key of a kind safix does not know",
            Self::PublicKey => "a public key",
            Self::Parameters => "key parameters",
            Self::Pkcs7 => "a PKCS#7 container",
            Self::Pkcs12 => "a PKCS#12 archive",
            Self::OtherBlock => "a PEM block of a kind safix does not know",
            Self::OtherDer => "a DER structure safix does not know",
        }
    }
}

impl fmt::Display for KeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.described())
    }
}

/// The elements of one DER SEQUENCE that is the whole input.
fn elements_of(der: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut outer = Der(der);
    let mut inner = Der(outer.element(0x30)?);
    if !outer.0.is_empty() {
        return None;
    }
    let mut elements = Vec::new();
    while !inner.0.is_empty() {
        elements.push(inner.any()?);
    }
    Some(elements)
}

/// Whether the content of a signed structure's first element begins as a
/// certificate's does, which a certificate request and a revocation list, of
/// the same outer structure, do not.
fn is_certificate_body(body: &[u8]) -> bool {
    let mut body = Der(body);
    let _version = body.element(0xA0);
    body.element(0x02).is_some() && (0..5).all(|_| body.element(0x30).is_some())
}

/// Why a stored value cannot be delivered as the declared type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyProblem {
    /// It holds nothing.
    Empty,
    /// It holds neither a PEM block nor one complete DER structure.
    NotKeyMaterial,
    /// A `BEGIN` or `END` line is unmatched, nested, or shares its line.
    Boundary,
    /// A block's body is not base64.
    Body(KeyMaterial),
    /// A block carries PEM headers, as a key encrypted in the traditional form
    /// does.
    Headers(KeyMaterial),
    /// A block's label says one thing and its bytes another; `None` where the
    /// bytes are not one complete DER structure.
    Mislabelled {
        /// What the label says.
        labelled: KeyMaterial,
        /// What the bytes are.
        holds: Option<KeyMaterial>,
    },
    /// It holds something the type does not deliver.
    Found(KeyMaterial),
    /// It holds more than one private key.
    SeveralKeys(usize),
    /// It holds one certificate, and the issuers were asked for.
    NoIssuer,
}

impl KeyProblem {
    /// What the operator does about it.
    #[must_use]
    pub const fn remedy(self) -> &'static str {
        match self {
            Self::Empty | Self::NotKeyMaterial | Self::Boundary | Self::Body(_) => {
                "Store PEM, each BEGIN and END line on a line of its own, or one DER structure and nothing after it."
            }
            Self::Found(KeyMaterial::EncryptedPkcs8) | Self::Headers(_) => {
                "safix opens no password-protected key. Store the key without a password; the file it is stored in is encrypted to its audience."
            }
            Self::Found(material) if material.is_private_key() => {
                "safix changes a key's encoding and never its structure. Convert it to PKCS#8 with a generator, or deliver the stored value as it is."
            }
            Self::Found(KeyMaterial::Pkcs12) => {
                "safix imports no PKCS#12 archive. Extract the certificate and the key as PEM and store those."
            }
            Self::Found(_) => "Name a source that holds what `type` asks for.",
            Self::Mislabelled { .. } => {
                "Store the block again from the tool that wrote it; its label and its contents disagree."
            }
            Self::SeveralKeys(_) => "Store each private key in an entry of its own.",
            Self::NoIssuer => {
                "Store the issuer certificates after the leaf, or ask for x509_certificate."
            }
        }
    }
}

impl fmt::Display for KeyProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("the stored value is empty"),
            Self::NotKeyMaterial => formatter
                .write_str("the stored value holds no PEM block and is not one DER structure"),
            Self::Boundary => formatter.write_str(
                "a BEGIN or END line of the stored PEM is unmatched or shares its line with other text",
            ),
            Self::Body(material) => {
                write!(formatter, "the body of a block labelled as {material} is not base64")
            }
            Self::Headers(material) => write!(
                formatter,
                "a block labelled as {material} carries PEM headers, as a password-protected key does"
            ),
            Self::Mislabelled {
                labelled,
                holds: Some(holds),
            } => write!(formatter, "a block labelled as {labelled} holds {holds}"),
            Self::Mislabelled {
                labelled,
                holds: None,
            } => write!(
                formatter,
                "a block labelled as {labelled} does not hold one complete DER structure"
            ),
            Self::Found(material) => write!(formatter, "the stored value holds {material}"),
            Self::SeveralKeys(count) => {
                write!(formatter, "the stored value holds {count} private keys")
            }
            Self::NoIssuer => formatter
                .write_str("the stored value holds one certificate and no issuer after it"),
        }
    }
}

type DerBytes = Zeroizing<Vec<u8>>;
type Judged<T> = std::result::Result<T, KeyProblem>;

/// One PEM block as it is written.
struct Block<'a> {
    label: &'a [u8],
    lines: Vec<&'a [u8]>,
    headers: bool,
}

impl Block<'_> {
    fn material(&self) -> KeyMaterial {
        KeyMaterial::of_label(self.label)
    }

    /// The bytes of a block whose label has been accepted, held to that label.
    fn decode(&self) -> Judged<DerBytes> {
        let labelled = self.material();
        if self.headers {
            return Err(KeyProblem::Headers(labelled));
        }
        let length = self.lines.iter().map(|line| line.len()).sum();
        let mut body = Zeroizing::new(Vec::with_capacity(length));
        for line in &self.lines {
            body.extend_from_slice(line);
        }
        let der = base64::decode_bytes(&body)
            .map(Zeroizing::new)
            .ok_or(KeyProblem::Body(labelled))?;
        let holds = KeyMaterial::of_der(&der);
        if holds == Some(labelled) {
            Ok(der)
        } else {
            Err(KeyProblem::Mislabelled { labelled, holds })
        }
    }
}

/// The label of a line that is exactly one boundary of this kind.
fn boundary<'a>(line: &'a [u8], opening: &[u8]) -> Option<&'a [u8]> {
    let label = line.strip_prefix(opening)?.strip_suffix(b"-----")?;
    (!label.is_empty() && !label.contains(&b'-')).then_some(label)
}

/// Whether a line has any part of a boundary in it.
fn mentions_boundary(line: &[u8]) -> bool {
    line.windows(10).any(|window| window == b"-----BEGIN")
        || line.windows(8).any(|window| window == b"-----END")
}

/// Every PEM block of a text, with what lies outside them left out.
fn blocks(text: &[u8]) -> Judged<Vec<Block<'_>>> {
    let mut blocks = Vec::new();
    let mut open: Option<Block<'_>> = None;
    for line in text.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii) {
        match open.take() {
            None => {
                if let Some(label) = boundary(line, b"-----BEGIN ") {
                    open = Some(Block {
                        label,
                        lines: Vec::new(),
                        headers: false,
                    });
                } else if mentions_boundary(line) {
                    return Err(KeyProblem::Boundary);
                }
            }
            Some(mut block) => {
                if boundary(line, b"-----END ").is_some_and(|label| label == block.label) {
                    blocks.push(block);
                    continue;
                }
                if mentions_boundary(line) {
                    return Err(KeyProblem::Boundary);
                }
                if line.contains(&b':') {
                    block.headers = true;
                } else {
                    block.lines.push(line);
                }
                open = Some(block);
            }
        }
    }
    if open.is_some() {
        return Err(KeyProblem::Boundary);
    }
    Ok(blocks)
}

/// The certificates a value holds, in order. Private keys and key parameters
/// beside them are passed over and never decoded; anything else is refused,
/// because leaving it out would change what the chain says.
fn certificates(value: &[u8]) -> Judged<Vec<DerBytes>> {
    if let Some(material) = KeyMaterial::of_der(value) {
        return match material {
            KeyMaterial::Certificate => Ok(vec![Zeroizing::new(value.to_vec())]),
            other => Err(KeyProblem::Found(other)),
        };
    }
    let blocks = blocks(value)?;
    let mut certificates = Vec::new();
    let mut passed_over = None;
    for block in &blocks {
        match block.material() {
            KeyMaterial::Certificate => certificates.push(block.decode()?),
            other if other.is_private_key() || other == KeyMaterial::Parameters => {
                passed_over = passed_over.or(Some(other));
            }
            other => return Err(KeyProblem::Found(other)),
        }
    }
    if certificates.is_empty() {
        return Err(passed_over.map_or(KeyProblem::NotKeyMaterial, KeyProblem::Found));
    }
    Ok(certificates)
}

/// The one private key a value holds, which must be unencrypted PKCS#8.
/// Whatever is not a private key is passed over.
fn private_key(value: &[u8]) -> Judged<DerBytes> {
    if let Some(material) = KeyMaterial::of_der(value) {
        return match material {
            KeyMaterial::Pkcs8 => Ok(Zeroizing::new(value.to_vec())),
            other => Err(KeyProblem::Found(other)),
        };
    }
    let blocks = blocks(value)?;
    let mut keys = blocks
        .iter()
        .filter(|block| block.material().is_private_key());
    let Some(key) = keys.next() else {
        return Err(blocks.first().map_or(KeyProblem::NotKeyMaterial, |block| {
            KeyProblem::Found(block.material())
        }));
    };
    let others = keys.count();
    if others > 0 {
        return Err(KeyProblem::SeveralKeys(others.saturating_add(1)));
    }
    if key.headers {
        return Err(KeyProblem::Headers(key.material()));
    }
    match key.material() {
        KeyMaterial::Pkcs8 => key.decode(),
        other => Err(KeyProblem::Found(other)),
    }
}

/// The columns of a PEM body line, as RFC 7468 §2 has a generator write it.
const PEM_COLUMNS: usize = 64;

/// The columns `base64` wraps its output at.
const BASE64_COLUMNS: usize = 76;

/// The base64 of these bytes in lines of this width, each ended by LF.
fn wrapped(out: &mut DerBytes, der: &[u8], columns: usize) {
    let body = Zeroizing::new(base64::encode(der));
    for line in body.as_bytes().chunks(columns) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
}

/// How many bytes [`wrapped`] writes.
fn wrapped_length(der: &[u8], columns: usize) -> usize {
    let body = der.len().div_ceil(3).saturating_mul(4);
    body.saturating_add(body.div_ceil(columns.max(1)))
}

/// The blocks as PEM, one after the other.
fn armoured(blocks: &[DerBytes], label: &str) -> DerBytes {
    let boundaries = label
        .len()
        .saturating_mul(2)
        .saturating_add("-----BEGIN -----\n-----END -----\n".len());
    // Sized before anything is written: a reallocation would leave a copy of
    // the key behind unzeroed.
    let length = blocks
        .iter()
        .map(|der| wrapped_length(der, PEM_COLUMNS).saturating_add(boundaries))
        .fold(0, usize::saturating_add);
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    for der in blocks {
        for part in ["-----BEGIN ", label, "-----\n"] {
            out.extend_from_slice(part.as_bytes());
        }
        wrapped(&mut out, der, PEM_COLUMNS);
        for part in ["-----END ", label, "-----\n"] {
            out.extend_from_slice(part.as_bytes());
        }
    }
    out
}

/// A stored value read as a declared type, ready to be written.
pub(crate) struct Converted {
    kind: KeyType,
    encoding: KeyEncoding,
    blocks: Vec<DerBytes>,
}

impl Converted {
    /// What is delivered.
    ///
    /// # Errors
    ///
    /// None in practice: the bytes are read from memory.
    pub(crate) fn value(&self) -> Result<Secret> {
        match (self.encoding, self.blocks.as_slice()) {
            (KeyEncoding::Der, [one]) => Secret::read_from(&mut one.as_slice()),
            _ => Secret::read_from(&mut armoured(&self.blocks, self.kind.label()).as_slice()),
        }
    }

    /// The other spellings of what is delivered that a program handed it is
    /// likely to print, for a run that masks it: each block's bytes, whose
    /// base64 the masking derives, and for a DER delivery the PEM a tool
    /// prints it as and the lines `base64` wraps it into.
    ///
    /// # Errors
    ///
    /// None in practice: the bytes are read from memory.
    pub(crate) fn spellings(&self) -> Result<Vec<Secret>> {
        let mut spellings = Vec::new();
        for der in &self.blocks {
            if self.encoding == KeyEncoding::Pem {
                spellings.push(Secret::read_from(&mut der.as_slice())?);
                continue;
            }
            let pem = armoured(std::slice::from_ref(der), self.kind.label());
            spellings.push(Secret::read_from(&mut pem.as_slice())?);
            let mut lines = Zeroizing::new(Vec::with_capacity(wrapped_length(der, BASE64_COLUMNS)));
            wrapped(&mut lines, der, BASE64_COLUMNS);
            spellings.push(Secret::read_from(&mut lines.as_slice())?);
        }
        Ok(spellings)
    }
}

/// Read a stored value as `kind`, to be written in `encoding`.
fn judge(kind: KeyType, encoding: KeyEncoding, value: &[u8]) -> Judged<Converted> {
    if value.trim_ascii().is_empty() {
        return Err(KeyProblem::Empty);
    }
    let blocks = match kind {
        KeyType::Pkcs8PrivateKey => vec![private_key(value)?],
        KeyType::CertificateChain => certificates(value)?,
        KeyType::Certificate => {
            let mut all = certificates(value)?;
            all.truncate(1);
            all
        }
        KeyType::IssuerChain => {
            let issuers: Vec<DerBytes> = certificates(value)?.into_iter().skip(1).collect();
            if issuers.is_empty() {
                return Err(KeyProblem::NoIssuer);
            }
            issuers
        }
    };
    Ok(Converted {
        kind,
        encoding,
        blocks,
    })
}

/// Convert the value `entry` reads to `kind` in `encoding`.
///
/// # Errors
///
/// [`Error::KeyUnconvertible`] naming the entry, the type and what was found,
/// and no byte of the value.
pub(crate) fn convert(
    entry: &str,
    kind: KeyType,
    encoding: KeyEncoding,
    value: &Secret,
) -> Result<Converted> {
    judge(kind, encoding, value.expose()).map_err(|problem| Error::KeyUnconvertible {
        entry: entry.to_owned(),
        kind: kind.as_str(),
        problem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_fixtures::{
        CERTIFICATE_INTERMEDIATE as INTERMEDIATE, CERTIFICATE_LEAF as LEAF, CERTIFICATE_REQUEST,
        CERTIFICATE_ROOT as ROOT, KEY_PKCS8 as KEY, KEY_PKCS8_ENCRYPTED, KEY_SEC1,
        KEY_SEC1_ENCRYPTED, PKCS12, RSA_PKCS1,
    };

    /// What is delivered, as bytes.
    fn delivered(kind: KeyType, encoding: KeyEncoding, value: &[u8]) -> Judged<Vec<u8>> {
        judge(kind, encoding, value).map(|converted| converted.value().unwrap().expose().to_vec())
    }

    fn pem(kind: KeyType, value: &str) -> Judged<String> {
        delivered(kind, KeyEncoding::Pem, value.as_bytes())
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn problem(kind: KeyType, value: &str) -> KeyProblem {
        pem(kind, value).unwrap_err()
    }

    fn der_of(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|line| !line.starts_with('-')).collect();
        base64::decode(&body).unwrap()
    }

    fn block(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn a_bundle_splits_into_its_leaf_its_issuers_and_the_whole_in_order() {
        let bundle = [LEAF, INTERMEDIATE, ROOT].concat();
        assert_eq!(pem(KeyType::Certificate, &bundle).unwrap(), LEAF);
        assert_eq!(
            pem(KeyType::IssuerChain, &bundle).unwrap(),
            [INTERMEDIATE, ROOT].concat()
        );
        assert_eq!(pem(KeyType::CertificateChain, &bundle).unwrap(), bundle);
    }

    /// Issuer order is not verified, so a chain stored root first is
    /// delivered root first, and its first certificate is its leaf.
    #[test]
    fn a_chain_out_of_issuer_order_keeps_the_order_it_is_stored_in() {
        let reversed = [ROOT, INTERMEDIATE, LEAF].concat();
        assert_eq!(pem(KeyType::CertificateChain, &reversed).unwrap(), reversed);
        assert_eq!(pem(KeyType::Certificate, &reversed).unwrap(), ROOT);
    }

    #[test]
    fn a_private_key_in_a_bundle_never_reaches_a_certificate_delivery() {
        for key in [
            KEY,
            KEY_SEC1,
            KEY_PKCS8_ENCRYPTED,
            KEY_SEC1_ENCRYPTED,
            RSA_PKCS1,
        ] {
            for bundle in [
                [key, LEAF, INTERMEDIATE].concat(),
                [LEAF, key, INTERMEDIATE].concat(),
                [LEAF, INTERMEDIATE, key].concat(),
            ] {
                assert_eq!(
                    pem(KeyType::CertificateChain, &bundle).unwrap(),
                    [LEAF, INTERMEDIATE].concat()
                );
                assert_eq!(pem(KeyType::Certificate, &bundle).unwrap(), LEAF);
                assert_eq!(pem(KeyType::IssuerChain, &bundle).unwrap(), INTERMEDIATE);
            }
        }
        let relabelled = KEY.replace("PRIVATE KEY", "CERTIFICATE");
        for value in [relabelled.clone(), [LEAF, &relabelled].concat()] {
            assert_eq!(
                problem(KeyType::Certificate, &value),
                KeyProblem::Mislabelled {
                    labelled: KeyMaterial::Certificate,
                    holds: Some(KeyMaterial::Pkcs8),
                }
            );
        }
    }

    #[test]
    fn a_key_is_read_out_of_a_bundle() {
        let bundle = [LEAF, KEY, INTERMEDIATE].concat();
        assert_eq!(pem(KeyType::Pkcs8PrivateKey, &bundle).unwrap(), KEY);
    }

    #[test]
    fn pem_and_der_convert_to_each_other() {
        for (kind, text) in [
            (KeyType::Certificate, LEAF),
            (KeyType::Pkcs8PrivateKey, KEY),
        ] {
            let der = der_of(text);
            assert_eq!(
                delivered(kind, KeyEncoding::Der, text.as_bytes()).unwrap(),
                der
            );
            assert_eq!(delivered(kind, KeyEncoding::Der, &der).unwrap(), der);
            assert_eq!(
                delivered(kind, KeyEncoding::Pem, &der).unwrap(),
                text.as_bytes()
            );
        }
        assert_eq!(
            delivered(KeyType::CertificateChain, KeyEncoding::Pem, &der_of(LEAF)).unwrap(),
            LEAF.as_bytes()
        );
    }

    #[test]
    fn text_around_blocks_crlf_and_a_missing_last_newline_are_read() {
        let noisy = format!(
            "subject=CN = leaf.example.test\n{LEAF}\n   1 s:/CN=Fixture\u{e9}\n{INTERMEDIATE}trailing"
        );
        let chain = [LEAF, INTERMEDIATE].concat();
        for text in [
            noisy.clone(),
            noisy.replace('\n', "\r\n"),
            chain.trim_end().to_owned(),
            chain.replace('\n', "\r\n").trim_end().to_owned(),
            chain.replace('\n', " \n  "),
        ] {
            assert_eq!(
                pem(KeyType::CertificateChain, &text).unwrap(),
                chain,
                "{text}"
            );
        }
        let latin = [b"caf\xe9\n".as_slice(), LEAF.as_bytes()].concat();
        assert_eq!(
            delivered(KeyType::Certificate, KeyEncoding::Pem, &latin).unwrap(),
            LEAF.as_bytes()
        );
    }

    #[test]
    fn a_key_that_is_not_pkcs8_is_refused_naming_what_it_is() {
        for (value, found) in [
            (KEY_SEC1.to_owned(), KeyMaterial::Sec1),
            (RSA_PKCS1.to_owned(), KeyMaterial::Pkcs1),
            (KEY_PKCS8_ENCRYPTED.to_owned(), KeyMaterial::EncryptedPkcs8),
            (LEAF.to_owned(), KeyMaterial::Certificate),
            (block("OPENSSH PRIVATE KEY", "AAAA"), KeyMaterial::OpenSsh),
            (
                block("FOO PRIVATE KEY", "AAAA"),
                KeyMaterial::OtherPrivateKey,
            ),
        ] {
            assert_eq!(
                problem(KeyType::Pkcs8PrivateKey, &value),
                KeyProblem::Found(found),
                "{value}"
            );
        }
        assert_eq!(
            problem(KeyType::Pkcs8PrivateKey, KEY_SEC1_ENCRYPTED),
            KeyProblem::Headers(KeyMaterial::Sec1)
        );
        assert_eq!(
            problem(KeyType::Pkcs8PrivateKey, &[KEY, KEY_SEC1].concat()),
            KeyProblem::SeveralKeys(2)
        );
        let relabelled = RSA_PKCS1.replace("RSA PRIVATE KEY", "PRIVATE KEY");
        assert_eq!(
            problem(KeyType::Pkcs8PrivateKey, &relabelled),
            KeyProblem::Mislabelled {
                labelled: KeyMaterial::Pkcs8,
                holds: Some(KeyMaterial::Pkcs1),
            }
        );
    }

    #[test]
    fn der_of_another_structure_is_refused_naming_what_it_is() {
        for (value, found) in [
            (der_of(KEY_SEC1), KeyMaterial::Sec1),
            (der_of(RSA_PKCS1), KeyMaterial::Pkcs1),
            (der_of(KEY_PKCS8_ENCRYPTED), KeyMaterial::EncryptedPkcs8),
            (der_of(CERTIFICATE_REQUEST), KeyMaterial::OtherDer),
            (base64::decode(PKCS12).unwrap(), KeyMaterial::Pkcs12),
        ] {
            for kind in KeyType::ALL {
                assert_eq!(
                    delivered(kind, KeyEncoding::Pem, &value).unwrap_err(),
                    KeyProblem::Found(found),
                    "{kind:?}"
                );
            }
        }
        assert_eq!(
            delivered(KeyType::Certificate, KeyEncoding::Pem, &der_of(KEY)).unwrap_err(),
            KeyProblem::Found(KeyMaterial::Pkcs8)
        );
    }

    #[test]
    fn what_is_not_a_certificate_is_refused_rather_than_left_out_of_a_chain() {
        for (label, found) in [
            ("TRUSTED CERTIFICATE", KeyMaterial::TrustedCertificate),
            ("PKCS7", KeyMaterial::Pkcs7),
            ("PUBLIC KEY", KeyMaterial::PublicKey),
            ("X509 CERTIFICATE", KeyMaterial::OtherBlock),
        ] {
            assert_eq!(
                problem(
                    KeyType::CertificateChain,
                    &[LEAF, &block(label, "AAAA")].concat()
                ),
                KeyProblem::Found(found)
            );
        }
        assert_eq!(
            problem(KeyType::Certificate, KEY),
            KeyProblem::Found(KeyMaterial::Pkcs8)
        );
        assert_eq!(problem(KeyType::IssuerChain, LEAF), KeyProblem::NoIssuer);
    }

    #[test]
    fn malformed_values_are_refused() {
        for (value, expected) in [
            (String::new(), KeyProblem::Empty),
            (" \r\n".to_owned(), KeyProblem::Empty),
            ("hunter2".to_owned(), KeyProblem::NotKeyMaterial),
            (
                LEAF.replacen("MII", "M!I", 1),
                KeyProblem::Body(KeyMaterial::Certificate),
            ),
            (
                block("CERTIFICATE", ""),
                KeyProblem::Mislabelled {
                    labelled: KeyMaterial::Certificate,
                    holds: None,
                },
            ),
            (
                block("CERTIFICATE", "MAMCAQA="),
                KeyProblem::Mislabelled {
                    labelled: KeyMaterial::Certificate,
                    holds: Some(KeyMaterial::OtherDer),
                },
            ),
            (
                block("CERTIFICATE", "MAQCAQA="),
                KeyProblem::Mislabelled {
                    labelled: KeyMaterial::Certificate,
                    holds: None,
                },
            ),
            (
                LEAF.replace("-----END CERTIFICATE-----\n", ""),
                KeyProblem::Boundary,
            ),
            (
                LEAF.replace("END CERTIFICATE", "END PRIVATE KEY"),
                KeyProblem::Boundary,
            ),
            (LEAF.replace('\n', ""), KeyProblem::Boundary),
            (LEAF.replace('\n', "\r"), KeyProblem::Boundary),
            (format!("cert: {LEAF}"), KeyProblem::Boundary),
        ] {
            assert_eq!(problem(KeyType::Certificate, &value), expected, "{value}");
        }
    }

    #[test]
    fn a_refusal_names_the_entry_and_the_type_and_quotes_no_label() {
        let value = [
            LEAF,
            &block("CANARY-FREE", "AAAA").replace("CANARY-FREE", "CANARY"),
        ]
        .concat();
        let secret = Secret::read_from(&mut value.as_bytes()).unwrap();
        let refusal = convert("tls", KeyType::CertificateChain, KeyEncoding::Pem, &secret)
            .err()
            .unwrap();
        assert_eq!(refusal.code().as_str(), "safix::key_unconvertible");
        let text = refusal.to_string();
        assert!(text.contains("tls") && text.contains("x509_certificate_chain"));
        assert!(!text.contains("CANARY"), "{text}");
        assert!(!format!("{refusal:?}").contains("CANARY"));
    }

    /// The buffer a key is written into is sized before the first byte, so
    /// that it is never moved and left unzeroed.
    #[test]
    fn the_armour_never_outgrows_its_buffer() {
        for length in 0..200_usize {
            let blocks = [
                Zeroizing::new(vec![7; length]),
                Zeroizing::new(vec![9; length.saturating_mul(3)]),
            ];
            for label in ["CERTIFICATE", "PRIVATE KEY"] {
                let expected: usize = blocks
                    .iter()
                    .map(|der| {
                        let body = der.len().div_ceil(3) * 4;
                        body + body.div_ceil(64) + 2 * label.len() + 33
                    })
                    .sum();
                assert_eq!(armoured(&blocks, label).len(), expected);
            }
        }
    }
}
