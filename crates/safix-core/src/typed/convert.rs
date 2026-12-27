//! `pkcs12_keystore` and `reencoded_private_key`: one entry derived from
//! others safix holds, by the pinned OpenSSL inside the envelope.
//!
//! The sources are staged as a script's dependencies are, and every command
//! names them by path, so no value is in an argument vector or an environment.
//! What each source is is judged here first, off its PEM armour, so that a
//! refusal names the mistake; OpenSSL then judges the content. The result is
//! read back through OpenSSL and compared with the sources before it is handed
//! on.
//!
//! A PKCS#12 file is written and never taken in. The one file read back is the
//! one written a moment before.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use zeroize::Zeroizing;

use super::Minted;
use super::options::{KeyFormat, Spec};
use super::pem::{self, Block};
use super::tools::{self, Tool};
use crate::der;
use crate::error::{Error, Result};
use crate::sandbox::ToolEnvelope;

/// PBKDF2 and MAC iterations of a written keystore. A reader runs it three
/// times, once for the MAC and once for each of the two encrypted parts, and
/// .NET's default loader refuses more than 300,000 in one run or 1,000,000 in
/// all.
const ITERATIONS: &str = "200000";

/// The longest first line OpenSSL reads of a password file; it cuts a longer
/// one short without saying so.
const PASSWORD_LIMIT: usize = 1023;

/// One source of a conversion, staged.
pub(crate) struct Source {
    /// The option that names it.
    pub(crate) option: &'static str,
    /// The entry it is.
    pub(crate) entry: String,
    /// Where it is staged.
    pub(crate) path: PathBuf,
}

/// One conversion's context.
pub(crate) struct Conversion<'a> {
    /// OpenSSL, inside the envelope.
    pub(crate) envelope: &'a ToolEnvelope,
    /// The entry the generator is declared on.
    pub(crate) generator: &'a str,
    /// The staging root, the one path the envelope can write.
    pub(crate) root: &'a Path,
    /// A directory in it for this conversion's own files.
    pub(crate) work: &'a Path,
    /// The staged sources.
    pub(crate) sources: &'a [Source],
    /// Whether the entry's file is the value itself, so a binary value is
    /// stored as it is rather than as base64.
    pub(crate) whole_file: bool,
}

/// The key algorithms these types carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyAlgorithm {
    Rsa,
    Ec,
    Ed25519,
}

/// A source that has been read as one private key.
struct Key {
    algorithm: KeyAlgorithm,
    /// Its public half, as `SubjectPublicKeyInfo` DER.
    public: Zeroizing<Vec<u8>>,
}

/// What a source refused for this reason says.
type Reason = String;

const ENCRYPTED: &str = "it is an encrypted private key, and a generator has no way to be told its passphrase. Store the key itself: `openssl pkey -in <file> | safix set <user> <entry>` asks for the passphrase and writes the open key to nothing but the pipe";
const OPENSSH: &str = "it is in OpenSSH's own private key format, which holds the same key in a container OpenSSL does not read. Store it as PKCS#8, PKCS#1 or SEC1 PEM";
const NO_KEY: &str = "it holds no PEM private key: this type reads one PKCS#8, PKCS#1 or SEC1 key between its BEGIN and END lines";
const UNREADABLE_KEY: &str =
    "OpenSSL cannot read it as a private key: the armour is right and the content is not";

/// Judge a private key by its armour.
fn judge_key(value: &[u8]) -> std::result::Result<(), Reason> {
    let blocks = pem::blocks(value).ok_or(NO_KEY)?;
    let mut keys = 0_usize;
    for block in &blocks {
        match block.label {
            // `openssl ecparam -genkey` writes the curve before the key.
            "EC PARAMETERS" => {}
            "ENCRYPTED PRIVATE KEY" => return Err(ENCRYPTED.to_owned()),
            "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" if block.encrypted => {
                return Err(ENCRYPTED.to_owned());
            }
            "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
                keys = keys.saturating_add(1);
            }
            "OPENSSH PRIVATE KEY" => return Err(OPENSSH.to_owned()),
            "DSA PRIVATE KEY" => {
                return Err("it is a DSA key; RSA, EC and Ed25519 keys are supported".to_owned());
            }
            "CERTIFICATE" => {
                return Err(
                    "it holds a certificate beside or instead of the key; keep each in an entry of its own"
                        .to_owned(),
                );
            }
            _ => {
                return Err(
                    "it holds a PEM block that is not a PKCS#8, PKCS#1 or SEC1 private key"
                        .to_owned(),
                );
            }
        }
    }
    match keys {
        0 => Err(NO_KEY.to_owned()),
        1 => Ok(()),
        _ => Err("it holds more than one private key".to_owned()),
    }
}

/// Judge an entry of certificates by its armour, and return the blocks.
fn judge_certificates(value: &[u8]) -> std::result::Result<Vec<Block<'_>>, Reason> {
    let blocks = pem::blocks(value)
        .ok_or("it is not PEM text: a BEGIN or END line is missing or does not match")?;
    if blocks
        .iter()
        .any(|block| block.label.ends_with("PRIVATE KEY"))
    {
        return Err(
            "it holds a private key among the certificates; keep the key in its own entry"
                .to_owned(),
        );
    }
    if blocks.iter().any(|block| block.label != "CERTIFICATE") {
        return Err("it holds a PEM block that is not a certificate".to_owned());
    }
    Ok(blocks)
}

/// Judge a keystore password, which reaches OpenSSL as the first line of a
/// file.
fn judge_password(value: &[u8]) -> std::result::Result<(), Reason> {
    if value.is_empty() {
        return Err(
            "it is empty; a keystore with an empty password is asked for with `empty_password = true` in place of `password`"
                .to_owned(),
        );
    }
    if value
        .iter()
        .any(|byte| matches!(byte, b'\n' | b'\r' | b'\0'))
    {
        return Err(
            "it holds a line break or a NUL byte, and a password ends at the first one, so the keystore would open with another password than the entry holds. A trailing newline is the usual case: store it again without one, as `printf %s` writes it"
                .to_owned(),
        );
    }
    if value.len() > PASSWORD_LIMIT {
        return Err(format!(
            "it is longer than {PASSWORD_LIMIT} bytes, and OpenSSL would use the first {PASSWORD_LIMIT} alone"
        ));
    }
    if std::str::from_utf8(value).is_err() {
        return Err(
            "it is not UTF-8 text, and readers disagree about any other password".to_owned(),
        );
    }
    Ok(())
}

impl Conversion<'_> {
    /// Run `openssl` with these arguments, or `None` when it exits non-zero.
    ///
    /// Its standard error is dropped: the caller says what was being asked,
    /// and nothing OpenSSL prints about a private file reaches a log.
    fn openssl(&self, arguments: &[&str]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let failed = |outcome| Tool::openssl().failed(self.generator, outcome);
        let mut child = self
            .envelope
            .command(Some(self.root))
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|cause| failed(format!("could not be started ({cause})")))?;
        let output = match child.stdout.take() {
            Some(mut stdout) => {
                let (mut buffer, filled) = crate::secret::read_zeroizing(&mut stdout)
                    .map_err(|cause| failed(format!("could not be read ({cause})")))?;
                buffer.truncate(filled);
                buffer
            }
            None => Zeroizing::new(Vec::new()),
        };
        let status = child
            .wait()
            .map_err(|cause| failed(format!("could not be waited on ({cause})")))?;
        // Recorded for the caller, which ends an interrupted run as one.
        if crate::generate::stopped(status).is_some() || status.code().is_none() {
            return Err(failed("was stopped by a signal".to_owned()));
        }
        Ok(status.success().then_some(output))
    }

    fn source(&self, option: &'static str) -> Result<&Source> {
        self.sources
            .iter()
            .find(|source| source.option == option)
            .ok_or_else(|| Error::NixSchemaMismatch {
                attribute: "flake.safix.lib.generatorPlan",
                cause: format!("'{}' has no staged {option}", self.generator),
            })
    }

    fn refused(&self, source: &Source, reason: impl Into<String>) -> Error {
        Error::GeneratorSourceRefused {
            generator: self.generator.to_owned(),
            option: source.option,
            entry: source.entry.clone(),
            reason: reason.into(),
        }
    }

    /// A source's bytes, with a PKCS#12 file refused whatever it was named as.
    fn read(&self, source: &Source) -> Result<Zeroizing<Vec<u8>>> {
        let value = tools::read_file(&source.path)?;
        if source.option != "password" && pem::is_pkcs12(&value) {
            return Err(Error::Pkcs12NotImported {
                generator: self.generator.to_owned(),
                option: source.option,
                entry: source.entry.clone(),
            });
        }
        Ok(value)
    }

    /// The result did not read back as what went into it.
    fn mismatch(&self) -> Error {
        Error::TypedGeneratorMismatch {
            generator: self.generator.to_owned(),
            role: super::PRIMARY.to_owned(),
        }
    }

    fn file(&self, name: &str) -> Result<String> {
        utf8(&self.work.join(name))
    }

    /// Read the `key` source as one private key.
    fn key(&self, source: &Source) -> Result<Key> {
        judge_key(&self.read(source)?).map_err(|reason| self.refused(source, reason))?;
        let path = utf8(&source.path)?;
        let public = self
            .openssl(&["pkey", "-in", &path, "-pubout", "-outform", "DER"])?
            .ok_or_else(|| self.refused(source, UNREADABLE_KEY))?;
        let algorithm = match der::public_key_algorithm(&public) {
            Some([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]) => KeyAlgorithm::Rsa,
            Some([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]) => KeyAlgorithm::Ec,
            Some([0x2b, 0x65, 0x70]) => KeyAlgorithm::Ed25519,
            _ => {
                return Err(self.refused(
                    source,
                    "its algorithm is not supported; RSA, EC and Ed25519 keys are",
                ));
            }
        };
        if self
            .openssl(&["pkey", "-in", &path, "-check", "-noout"])?
            .is_none()
        {
            return Err(self.refused(
                source,
                "OpenSSL finds it inconsistent: its parts do not make one key",
            ));
        }
        Ok(Key { algorithm, public })
    }

    /// `reencoded_private_key`.
    pub(crate) fn reencode(&self, format: KeyFormat) -> Result<Minted> {
        let source = self.source("key")?;
        let key = self.key(source)?;
        let label = match (key.algorithm, format) {
            (KeyAlgorithm::Rsa | KeyAlgorithm::Ec, KeyFormat::Pkcs8) => "PRIVATE KEY",
            (KeyAlgorithm::Rsa, KeyFormat::Pkcs1) => "RSA PRIVATE KEY",
            (KeyAlgorithm::Ec, KeyFormat::Sec1) => "EC PRIVATE KEY",
            (KeyAlgorithm::Ec, KeyFormat::Pkcs1) => {
                return Err(self.refused(
                    source,
                    "it is an EC key, and PKCS#1 holds RSA keys alone; its other form is `sec1`",
                ));
            }
            (KeyAlgorithm::Rsa, KeyFormat::Sec1) => {
                return Err(self.refused(
                    source,
                    "it is an RSA key, and SEC1 holds EC keys alone; its other form is `pkcs1`",
                ));
            }
            (KeyAlgorithm::Ed25519, _) => {
                return Err(self.refused(
                    source,
                    "it is an Ed25519 key, which has the one PKCS#8 form it is already in; use the entry itself",
                ));
            }
        };
        let path = utf8(&source.path)?;
        let mut arguments = vec!["pkey", "-in", path.as_str()];
        if format != KeyFormat::Pkcs8 {
            arguments.push("-traditional");
        }
        let value = self
            .openssl(&arguments)?
            .ok_or_else(|| self.refused(source, UNREADABLE_KEY))?;
        let right = pem::blocks(&value)
            .is_some_and(|blocks| matches!(blocks.as_slice(), [one] if one.label == label));
        if !right {
            return Err(self.mismatch());
        }
        let written = self.work.join("key.pem");
        write(&written, &value)?;
        let written = utf8(&written)?;
        let public = self.openssl(&["pkey", "-in", &written, "-pubout", "-outform", "DER"])?;
        if public.as_deref() != Some(&*key.public) {
            return Err(self.mismatch());
        }
        Ok(Minted {
            primary: value,
            roles: Vec::new(),
        })
    }

    /// Refuse a certificate that is not the key's.
    fn certifies(&self, source: &Source, path: &str, key: &Key) -> Result<()> {
        let public = self
            .openssl(&["x509", "-in", path, "-noout", "-pubkey"])?
            .ok_or_else(|| self.refused(source, "OpenSSL cannot read it as a certificate"))?;
        if der::pem(&public, "PUBLIC KEY").as_deref() != Some(&*key.public) {
            return Err(self.refused(
                source,
                format!(
                    "it certifies another key than '{}' holds",
                    self.source("key")?.entry
                ),
            ));
        }
        Ok(())
    }

    /// The chain's certificates as DER, each of them the issuer of the one
    /// before it, the first of `certificate`, which is the file `leaf`.
    fn chain(
        &self,
        source: &Source,
        leaf: &str,
        certificate: &[u8],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        let value = self.read(source)?;
        let blocks = judge_certificates(&value).map_err(|reason| self.refused(source, reason))?;
        if blocks.is_empty() {
            return Err(self.refused(
                source,
                "it holds no certificate; leave `chain` out where there is no intermediate",
            ));
        }
        let mut before = leaf.to_owned();
        let mut chain = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let position = index.saturating_add(1);
            let path = self.work.join(format!("chain-{position}.pem"));
            write(&path, block.text.as_bytes())?;
            let path = utf8(&path)?;
            if self.openssl(&["x509", "-in", &path, "-noout"])?.is_none() {
                return Err(self.refused(
                    source,
                    format!("OpenSSL cannot read certificate {position} of it"),
                ));
            }
            let der = der::pem(block.text.as_bytes(), "CERTIFICATE").ok_or_else(|| {
                self.refused(
                    source,
                    format!("certificate {position} of it is not strict PEM"),
                )
            })?;
            // The link alone: whether the pair is in date or anchored in a
            // root is the reader's question, on the day it reads. OpenSSL
            // calls a certificate verified by itself where it is the trusted
            // one, so a repeated one is told apart first.
            let repeated = chain
                .last()
                .map_or(certificate, |last: &Zeroizing<Vec<u8>>| last.as_slice())
                == der.as_slice();
            let linked = !repeated
                && self
                    .openssl(&[
                        "verify",
                        "-partial_chain",
                        "-no_check_time",
                        "-ignore_critical",
                        "-trusted",
                        &path,
                        &before,
                    ])?
                    .is_some();
            if !linked {
                return Err(self.refused(
                    source,
                    format!(
                        "certificate {position} of it did not issue {}. A chain starts with the certificate's own issuer and goes on issuer by issuer, without the certificate itself",
                        if index == 0 {
                            "the certificate".to_owned()
                        } else {
                            format!("certificate {index}")
                        }
                    ),
                ));
            }
            chain.push(der);
            before = path;
        }
        Ok(chain)
    }

    /// `pkcs12_keystore`.
    pub(crate) fn keystore(
        &self,
        password: bool,
        chained: bool,
        friendly_name: Option<&str>,
    ) -> Result<Minted> {
        let password = if password {
            let source = self.source("password")?;
            judge_password(&self.read(source)?).map_err(|reason| self.refused(source, reason))?;
            format!("file:{}", utf8(&source.path)?)
        } else {
            "pass:".to_owned()
        };
        let key_source = self.source("key")?;
        let key = self.key(key_source)?;
        let key_path = utf8(&key_source.path)?;

        let source = self.source("certificate")?;
        let value = self.read(source)?;
        let blocks = judge_certificates(&value).map_err(|reason| self.refused(source, reason))?;
        let [certificate] = blocks.as_slice() else {
            return Err(self.refused(
                source,
                if blocks.is_empty() {
                    "it holds no PEM certificate"
                } else {
                    "it holds more than one certificate; keep the issuers in an entry named by `chain`"
                },
            ));
        };
        let certificate_path = utf8(&source.path)?;
        self.certifies(source, &certificate_path, &key)?;
        let certificate = der::pem(certificate.text.as_bytes(), "CERTIFICATE")
            .ok_or_else(|| self.refused(source, "it is not strict PEM"))?;

        let chain_path;
        let mut chain = Vec::new();
        let written = self.file("keystore.p12")?;
        let mut arguments = vec![
            "pkcs12",
            "-export",
            "-inkey",
            &key_path,
            "-in",
            &certificate_path,
            "-keypbe",
            "AES-256-CBC",
            "-certpbe",
            "AES-256-CBC",
            "-macalg",
            "SHA256",
            "-iter",
            ITERATIONS,
            "-passout",
            &password,
            "-out",
            &written,
        ];
        if let Some(name) = friendly_name {
            arguments.extend(["-name", name]);
        }
        if chained {
            let source = self.source("chain")?;
            chain = self.chain(source, &certificate_path, &certificate)?;
            chain_path = utf8(&source.path)?;
            arguments.extend(["-certfile", &chain_path]);
        }
        if self.openssl(&arguments)?.is_none() {
            return Err(Tool::openssl().failed(
                self.generator,
                "refused to write the keystore from sources it had read".to_owned(),
            ));
        }
        self.reopened(&written, &password, &key_path, &certificate, &chain)?;

        let archive = tools::read_file(Path::new(&written))?;
        Ok(Minted {
            primary: if self.whole_file {
                archive
            } else {
                Zeroizing::new(crate::base64::encode(&archive).into_bytes())
            },
            roles: Vec::new(),
        })
    }

    /// Open the written keystore with the password it was written under, and
    /// hold its key, its certificate and its chain to the sources.
    fn reopened(
        &self,
        written: &str,
        password: &str,
        key: &str,
        certificate: &[u8],
        chain: &[Zeroizing<Vec<u8>>],
    ) -> Result<()> {
        let open = |select: &[&str]| -> Result<Zeroizing<Vec<u8>>> {
            let mut arguments = vec!["pkcs12", "-in", written, "-passin", password];
            arguments.extend(select);
            self.openssl(&arguments)?.ok_or_else(|| self.mismatch())
        };
        let source = self
            .openssl(&["pkey", "-in", key])?
            .and_then(|text| der::pem(&text, "PRIVATE KEY"));
        let held = der::pem(&open(&["-nocerts", "-noenc"])?, "PRIVATE KEY");
        if source.is_none() || source != held {
            return Err(self.mismatch());
        }
        let certificates = |text: &[u8]| -> Option<Vec<Zeroizing<Vec<u8>>>> {
            pem::blocks(text)?
                .iter()
                .map(|block| der::pem(block.text.as_bytes(), "CERTIFICATE"))
                .collect()
        };
        let leaf = certificates(&open(&["-clcerts", "-nokeys"])?);
        let issuers = certificates(&open(&["-cacerts", "-nokeys"])?);
        let same = matches!(leaf.as_deref(), Some([one]) if one.as_slice() == certificate)
            && issuers.as_deref() == Some(chain);
        if same { Ok(()) } else { Err(self.mismatch()) }
    }

    /// Run the conversion `spec` asks for, or `None` for a type that converts
    /// nothing.
    pub(crate) fn run(&self, spec: &Spec) -> Result<Option<Minted>> {
        match spec {
            Spec::Pkcs12Keystore {
                chain,
                password,
                friendly_name,
                ..
            } => self
                .keystore(
                    password.is_some(),
                    chain.is_some(),
                    friendly_name.as_deref(),
                )
                .map(Some),
            Spec::ReencodedPrivateKey { format, .. } => self.reencode(*format).map(Some),
            _ => Ok(None),
        }
    }
}

/// Write one of a conversion's own files.
fn write(path: &Path, value: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(value))
        .map_err(|cause| Error::StagingUnusable {
            path: path.display().to_string(),
            cause,
        })
}

fn utf8(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::StagingUnusable {
            path: path.display().to_string(),
            cause: std::io::Error::other("the staging root's path is not UTF-8"),
        })
}

#[cfg(test)]
mod tests {
    use super::{PASSWORD_LIMIT, judge_certificates, judge_key, judge_password};

    fn block(label: &str) -> String {
        format!("-----BEGIN {label}-----\nAA==\n-----END {label}-----\n")
    }

    #[test]
    fn one_open_key_is_accepted_in_each_envelope() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            assert!(judge_key(block(label).as_bytes()).is_ok(), "{label}");
        }
        let with_curve = format!("{}{}", block("EC PARAMETERS"), block("EC PRIVATE KEY"));
        assert!(judge_key(with_curve.as_bytes()).is_ok());
    }

    #[test]
    fn each_other_key_is_refused_by_name() {
        let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,00\n\nAA==\n-----END RSA PRIVATE KEY-----\n";
        let two = block("PRIVATE KEY").repeat(2);
        let both = format!("{}{}", block("PRIVATE KEY"), block("CERTIFICATE"));
        for (value, word) in [
            (block("ENCRYPTED PRIVATE KEY"), "encrypted"),
            (legacy.to_owned(), "encrypted"),
            (block("OPENSSH PRIVATE KEY"), "OpenSSH"),
            (block("DSA PRIVATE KEY"), "DSA"),
            (two, "more than one"),
            (both, "certificate"),
            (block("PUBLIC KEY"), "not a PKCS#8"),
            ("plain".to_owned(), "no PEM"),
            (String::new(), "no PEM"),
        ] {
            let reason = judge_key(value.as_bytes()).expect_err(word);
            assert!(reason.contains(word), "{word}: {reason}");
        }
    }

    /// A label is part of the value, so an unknown one is not repeated.
    #[test]
    fn a_label_safix_does_not_know_is_not_quoted() {
        let value = block("CANARY LABEL");
        for reason in [
            judge_key(value.as_bytes()).err(),
            judge_certificates(value.as_bytes()).err(),
        ] {
            assert!(
                !reason
                    .expect("an unknown block was read")
                    .contains("CANARY")
            );
        }
    }

    #[test]
    fn a_key_among_certificates_is_refused() {
        let mixed = format!("{}{}", block("CERTIFICATE"), block("EC PRIVATE KEY"));
        let reason = judge_certificates(mixed.as_bytes()).err().unwrap();
        assert!(reason.contains("private key"), "{reason}");
    }

    #[test]
    fn a_password_openssl_would_shorten_is_refused() {
        for good in ["-x", "pass:word", "two words", " edge ", "pässwörd"] {
            assert!(judge_password(good.as_bytes()).is_ok(), "{good:?}");
        }
        assert!(judge_password(&vec![b'a'; PASSWORD_LIMIT]).is_ok());
        for (bad, word) in [
            (b"".to_vec(), "empty"),
            (b"word\n".to_vec(), "newline"),
            (b"word\r\n".to_vec(), "newline"),
            (b"a\0b".to_vec(), "NUL"),
            (vec![b'a'; PASSWORD_LIMIT + 1], "longer"),
            (vec![0xe4], "UTF-8"),
        ] {
            let reason = judge_password(&bad).expect_err(word);
            assert!(reason.contains(word), "{word}: {reason}");
        }
    }
}
