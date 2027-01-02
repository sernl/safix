//! Generators that mint a value from a type and its options rather than from a
//! script.
//!
//! Each type is minted by one of five routes, the cheapest that suffices:
//!
//! - in process from the operating system's random source alone
//!   (`password`, `passphrase`, `mnemonic`, `hex`, `base64`, `uuid`);
//! - in process for the random bytes, with the scalar multiplication delegated
//!   to `age-keygen -y` (`wireguard_private_key`, `age_identity`);
//! - by a pinned tool driven with an argument vector safix owns, outside the
//!   envelope, writing into a directory inside the staging root
//!   (`ssh_private_key`, `rsa_private_key`, `jwk_private_key`,
//!   `openpgp_private_key`, and `age_identity` with `hybrid`), or to standard
//!   output (`dhparams`);
//! - inside the envelope by the same pinned OpenSSL, from other entries staged
//!   beside it (`pkcs12_keystore`, `reencoded_private_key`);
//! - inside the envelope through nixpkgs, because the code is not safix's
//!   (`command`) or no tool on the wrapper's `PATH` performs the step
//!   (`x509_identity`).
//!
//! All but the last return their values here; the last is a fragment
//! [`crate::generate`] runs exactly as it runs a script, and [`fragment`] and
//! [`collect_fragment`] are its two halves. Either way the values come back in
//! the order of the generator's outputs, so the empty-value refusal, the
//! validation, the write, the commit and the definition record are the one
//! path a script generator takes.
//!
//! A key type checks that its halves belong together before it returns, and a
//! disagreement is [`Error::TypedGeneratorMismatch`] with nothing written.

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{Generator, TypedKind};
use crate::random::Os;
use crate::sandbox::ToolEnvelope;
use crate::secret::Secret;
use crate::staging::Staging;

mod convert;
mod dh;
mod jwk;
mod openpgp;
pub(crate) mod options;
pub(crate) mod pem;
mod random_types;
mod ssh;
mod tools;
mod wordlist;
mod x25519;

use options::Spec;
use tools::Tool;

pub(crate) fn require_tool(kind: TypedKind, generator: &str) -> Result<()> {
    let tool = match kind {
        TypedKind::WireguardPrivateKey | TypedKind::AgeIdentity => Tool::age_keygen(),
        TypedKind::SshPrivateKey | TypedKind::RsaPrivateKey | TypedKind::JwkPrivateKey => {
            Tool::ssh_keygen()
        }
        TypedKind::OpenpgpPrivateKey => Tool::gpg(),
        TypedKind::Dhparams => Tool::openssl(),
        _ if kind.converts() => return conversion_envelope(generator).map(drop),
        _ => return Ok(()),
    };
    tool.located()
        .map(drop)
        .ok_or_else(|| tool.failed(generator, "not found or not executable".to_owned()))
}

/// What one typed mint produced: the primary value, and each further role.
pub(crate) struct Minted {
    /// The value of the entry the generator is declared on.
    pub(crate) primary: Zeroizing<Vec<u8>>,
    /// Each further role, by name.
    pub(crate) roles: Vec<(&'static str, Zeroizing<Vec<u8>>)>,
}

/// The name the primary value is addressed by, among roles.
const PRIMARY: &str = "primary";

/// A generator's options read into what it mints.
///
/// The options must arrive with every default written out, because that is
/// what the definition digest covers: a resolver projecting them any other way
/// would record two digests for one declaration, and the runtime says so here
/// rather than committing a record the other resolver would contradict.
///
/// # Errors
///
/// [`Error::NixSchemaMismatch`] when the options the resolver emitted are not
/// ones the type takes, or are not written out in full.
pub(crate) fn spec_of(kind: TypedKind, record: &Generator) -> Result<Spec> {
    let mismatch = |cause| Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.placements",
        cause,
    };
    let spec = options::spec(kind, &record.options).map_err(mismatch)?;
    if options::effective(kind, &record.options).as_ref() != Ok(&record.options) {
        return Err(mismatch(format!(
            "the {} options are not projected with every default written out",
            kind.as_str()
        )));
    }
    Ok(spec)
}

/// Which role each output receives: the primary for the entry the generator
/// is declared on, and its declared `output` for every other.
fn role_of<'a>(generator: &str, record: &'a Generator, output: &str) -> Result<&'a str> {
    if output == generator {
        return Ok(PRIMARY);
    }
    record
        .files
        .get(output)
        .and_then(|file| file.output.as_deref())
        .ok_or_else(|| Error::NixSchemaMismatch {
            attribute: "flake.safix.lib.placements",
            cause: format!(
                "'{output}' is an output of the typed generator '{generator}' and names no role"
            ),
        })
}

fn secret_of(bytes: &[u8]) -> Result<Secret> {
    let mut reader = bytes;
    Secret::read_from(&mut reader)
}

/// Arrange the minted values in the order of the generator's outputs.
///
/// A role the type does not have, or a private role bound for an output stored
/// in the clear, is refused before any value is handed on: the resolvers refuse
/// both at evaluation, and a resolver that did not would otherwise publish
/// private key material.
fn assemble(
    generator: &str,
    record: &Generator,
    outputs: &[String],
    minted: &Minted,
) -> Result<Vec<Secret>> {
    let kind = record.kind.map_or("a script generator", TypedKind::as_str);
    let mismatch = |cause| Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.placements",
        cause,
    };
    outputs
        .iter()
        .map(|output| {
            let role = role_of(generator, record, output)?;
            if role == PRIMARY {
                return secret_of(&minted.primary);
            }
            let known = record.kind.map(options::roles).unwrap_or_default();
            if !known.contains(&role) {
                return Err(mismatch(format!(
                    "'{output}' names the role '{role}', which {kind} does not have; it has {}",
                    if known.is_empty() {
                        "none".to_owned()
                    } else {
                        known.join(", ")
                    }
                )));
            }
            if options::is_private_role(role)
                && record.files.get(output).is_some_and(|file| !file.secret)
            {
                return Err(mismatch(format!(
                    "'{output}' receives the private role '{role}' and is not secret"
                )));
            }
            let value = minted
                .roles
                .iter()
                .find_map(|(name, value)| (*name == role).then_some(value))
                .ok_or_else(|| mismatch(format!("{kind} minted no '{role}' for '{output}'")))?;
            secret_of(value)
        })
        .collect()
}

/// Mint a typed generator that runs no fragment, and return its values in the
/// order of `outputs`.
///
/// A type a tool mints into a file gets a staging root of its own, under the
/// same memory-backed rule and acknowledgement a script's has; a type minted
/// in process touches no filesystem at all.
///
/// # Errors
///
/// [`Error::RandomnessUnavailable`], [`Error::GeneratorToolFailed`],
/// [`Error::TypedGeneratorMismatch`], the staging refusals, and
/// [`Error::NixSchemaMismatch`] for options or roles the resolver should have
/// refused.
pub(crate) fn mint(
    kind: TypedKind,
    record: &Generator,
    generator: &str,
    outputs: &[String],
    allow_disk_staging: bool,
) -> Result<Vec<Secret>> {
    let spec = spec_of(kind, record)?;
    let mut source = Os;
    let random = |value: Zeroizing<Vec<u8>>| Minted {
        primary: value,
        roles: Vec::new(),
    };
    let staged = |run: &dyn Fn(&Path) -> Result<Minted>| -> Result<Minted> {
        let staging = Staging::establish(allow_disk_staging)?;
        let work = staging.directory(Path::new("work"))?;
        let _writing = crate::staging::writing(&work)?;
        run(&work)
    };
    let minted = match spec {
        Spec::Password { length, charset } => {
            random(random_types::password(&mut source, length, charset)?)
        }
        Spec::Passphrase { words, separator } => {
            random(random_types::passphrase(&mut source, words, &separator)?)
        }
        Spec::Mnemonic { words } => random(random_types::mnemonic(&mut source, words)?),
        Spec::Hex { bytes } => random(random_types::hex(&mut source, bytes)?),
        Spec::Base64 { bytes } => random(random_types::base64(&mut source, bytes)?),
        Spec::Uuid => random(random_types::uuid(&mut source)?),
        Spec::WireguardPrivateKey => {
            x25519::wireguard(&mut source, &Tool::age_keygen(), generator)?
        }
        Spec::AgeIdentity { hybrid } => {
            x25519::age(&mut source, &Tool::age_keygen(), generator, hybrid)?
        }
        Spec::SshPrivateKey { algorithm, comment } => staged(&|work| {
            ssh::ssh(
                &Tool::ssh_keygen(),
                generator,
                work,
                algorithm,
                comment.as_deref(),
            )
        })?,
        Spec::RsaPrivateKey { bits } => {
            staged(&|work| ssh::rsa(&Tool::ssh_keygen(), generator, work, bits))?
        }
        Spec::JwkPrivateKey { algorithm, kid } => staged(&|work| {
            jwk::jwk(
                &Tool::ssh_keygen(),
                generator,
                work,
                algorithm,
                kid.as_deref(),
            )
        })?,
        Spec::OpenpgpPrivateKey {
            user_id,
            algorithm,
            sign,
            encrypt,
        } => staged(&|work| {
            openpgp::openpgp(
                &Tool::gpg(),
                generator,
                work,
                &user_id,
                algorithm,
                (sign, encrypt),
            )
        })?,
        Spec::Dhparams { group } => dh::dhparams(&Tool::openssl(), generator, group)?,
        Spec::Command { .. }
        | Spec::X509Identity { .. }
        | Spec::Pkcs12Keystore { .. }
        | Spec::ReencodedPrivateKey { .. } => {
            return Err(Error::NixSchemaMismatch {
                attribute: "flake.safix.lib.placements",
                cause: format!("{} runs inside the envelope", kind.as_str()),
            });
        }
    };
    assemble(generator, record, outputs, &minted)
}

/// Ask, before anything mints, whether OpenSSL runs inside the envelope here.
///
/// # Errors
///
/// [`Error::GeneratorToolFailed`] naming `generator` when OpenSSL is absent or
/// is not OpenSSL 3, and the envelope's own refusals.
pub(crate) fn conversion_envelope(generator: &str) -> Result<ToolEnvelope> {
    let tool = Tool::openssl();
    let program = tool
        .located()
        .ok_or_else(|| tool.failed(generator, "was not found".to_owned()))?;
    let version = ToolEnvelope::probe(program, "version")?
        .map_err(|outcome| tool.failed(generator, outcome))?;
    let (envelope, answer) = version;
    let major = answer
        .strip_prefix("OpenSSL ")
        .and_then(|rest| rest.split('.').next())
        .and_then(|major| major.parse::<u32>().ok());
    if major.is_some_and(|major| major >= 3) {
        Ok(envelope)
    } else {
        Err(tool.failed(generator, "is not OpenSSL 3 or later".to_owned()))
    }
}

/// Mint a typed generator that derives its value from other entries, and
/// return its values in the order of `outputs`.
///
/// `staged` gives the path under `tree` each entry the options name was staged
/// at. `whole_file` says the entry's file is the value itself.
///
/// # Errors
///
/// [`Error::GeneratorSourceRefused`] and [`Error::Pkcs12NotImported`] for a
/// source that is not what its option takes,
/// [`Error::TypedGeneratorMismatch`] for a result that does not read back as
/// its sources, and [`Error::GeneratorToolFailed`].
#[expect(
    clippy::too_many_arguments,
    reason = "one mint's whole context, read here once"
)]
pub(crate) fn convert(
    kind: TypedKind,
    record: &Generator,
    generator: &str,
    outputs: &[String],
    tree: &crate::inputs::Tree,
    envelope: &ToolEnvelope,
    whole_file: bool,
    staged: &dyn Fn(&str) -> Result<std::path::PathBuf>,
) -> Result<Vec<Secret>> {
    let spec = spec_of(kind, record)?;
    let sources = options::sources(kind)
        .iter()
        .filter_map(|option| match record.options.get(*option) {
            Some(crate::model::OptionValue::Str(entry)) => Some((*option, entry)),
            _ => None,
        })
        .map(|(option, entry)| {
            Ok(convert::Source {
                option,
                entry: entry.clone(),
                path: staged(entry)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let work = tree.directory("work")?;
    let _writing = crate::staging::writing(&work)?;
    let minted = convert::Conversion {
        envelope,
        generator,
        root: tree.root(),
        work: &work,
        sources: &sources,
        whole_file,
    }
    .run(&spec)?
    .ok_or_else(|| Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.placements",
        cause: format!("{} derives nothing from another entry", kind.as_str()),
    })?;
    assemble(generator, record, outputs, &minted)
}

/// The script a fragment-running typed generator hands the envelope, the
/// environment it reads its options from, and the files under `$out` it
/// writes, one per role.
pub(crate) struct Fragment {
    /// The shell fragment.
    pub(crate) script: String,
    /// Variables naming options, none of which is a value.
    pub(crate) environment: Vec<(&'static str, String)>,
    /// The role each file under `$out` holds, by the file's own name.
    pub(crate) files: &'static [(&'static str, &'static str)],
}

/// The fragment `x509_identity` runs: reviewed, compiled into this binary.
const X509: &str = include_str!("x509.sh");

/// The status the `x509_identity` fragment exits with when its own halves
/// disagree.
pub(crate) const X509_MISMATCH: i32 = 65;

/// The fragment a `command` or `x509_identity` generator runs.
///
/// # Errors
///
/// [`Error::NixSchemaMismatch`] for any other type.
pub(crate) fn fragment(kind: TypedKind, record: &Generator) -> Result<Fragment> {
    match spec_of(kind, record)? {
        Spec::Command { command } => Ok(Fragment {
            script: format!("{{\n{command}\n}} >\"$out/value\""),
            environment: Vec::new(),
            files: &[("value", PRIMARY)],
        }),
        Spec::X509Identity {
            san,
            server_auth,
            client_auth,
            days,
        } => {
            let names: Vec<String> = san
                .iter()
                .map(|entry| match entry {
                    options::San::Dns(name) => format!("DNS:{name}"),
                    options::San::Ip(address) => format!("IP:{address}"),
                })
                .collect();
            let common = san
                .iter()
                .find_map(|entry| match entry {
                    options::San::Dns(name) if name.len() <= 64 => Some(name.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| "safix generated identity".to_owned());
            let usages: Vec<&str> = [(server_auth, "serverAuth"), (client_auth, "clientAuth")]
                .into_iter()
                .filter_map(|(on, name)| on.then_some(name))
                .collect();
            Ok(Fragment {
                script: X509.to_owned(),
                environment: vec![
                    ("SAFIX_X509_SAN", names.join(",")),
                    ("SAFIX_X509_CN", common),
                    ("SAFIX_X509_USAGES", usages.join(",")),
                    ("SAFIX_X509_DAYS", days.to_string()),
                ],
                files: &[
                    ("identity", PRIMARY),
                    ("certificate", "certificate"),
                    ("private_key", "private_key"),
                ],
            })
        }
        _ => Err(Error::NixSchemaMismatch {
            attribute: "flake.safix.lib.placements",
            cause: format!("{} runs no fragment", kind.as_str()),
        }),
    }
}

/// Read the files a fragment wrote under `$out` and arrange them in the order
/// of the generator's outputs.
///
/// A primary value that is empty or only whitespace is refused, which is
/// stricter than a script's empty-only rule because a command's trailing
/// newline is the usual shape of a mistake.
///
/// # Errors
///
/// [`Error::GeneratorOutputMissing`] for a file the fragment did not write,
/// [`Error::GeneratorProducedNothing`] for a whitespace-only value, and what
/// reading a file fails with.
pub(crate) fn collect_fragment(
    fragment: &Fragment,
    out: &Path,
    record: &Generator,
    generator: &str,
    outputs: &[String],
) -> Result<Vec<Secret>> {
    let mut primary = None;
    let mut roles = Vec::with_capacity(fragment.files.len());
    for (file, role) in fragment.files {
        let path = out.join(file);
        if !crate::staging::is_output(&path) {
            return Err(Error::GeneratorOutputMissing {
                generator: generator.to_owned(),
                output: (*file).to_owned(),
                produced: crate::staging::names_in(out),
            });
        }
        let value = tools::read_file(&path)?;
        if *role == PRIMARY {
            if value.iter().all(u8::is_ascii_whitespace) {
                return Err(Error::GeneratorProducedNothing {
                    generator: generator.to_owned(),
                    output: generator.to_owned(),
                });
            }
            primary = Some(value);
        } else {
            roles.push((*role, value));
        }
    }
    let minted = Minted {
        primary: primary.ok_or_else(|| Error::GeneratorOutputMissing {
            generator: generator.to_owned(),
            output: PRIMARY.to_owned(),
            produced: crate::staging::names_in(out),
        })?,
        roles,
    };
    assemble(generator, record, outputs, &minted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(value: serde_json::Value) -> Generator {
        let mut base = serde_json::json!({
            "dependencies": [],
            "description": null,
            "files": {},
            "network": false,
            "prompts": {},
            "runtimeInputs": ["coreutils"],
            "script": "",
            "share": false,
            "validation": null,
        });
        if let (Some(base), serde_json::Value::Object(fields)) = (base.as_object_mut(), value) {
            base.extend(fields);
        }
        serde_json::from_value(base).unwrap()
    }

    fn minted() -> Minted {
        Minted {
            primary: Zeroizing::new(b"identity".to_vec()),
            roles: vec![
                ("certificate", Zeroizing::new(b"certificate".to_vec())),
                ("private_key", Zeroizing::new(b"key".to_vec())),
            ],
        }
    }

    fn x509(files: &serde_json::Value) -> Generator {
        record(serde_json::json!({
            "type": "x509_identity",
            "options": {
                "san": ["dns:a.example.org"],
                "usages": ["server_auth"],
                "valid_for": "30d",
                "issuer": "self_signed",
                "algorithm": "p256",
            },
            "files": files,
        }))
    }

    #[test]
    fn options_without_a_default_written_out_are_a_schema_mismatch() {
        let full = record(serde_json::json!({
            "type": "password",
            "options": { "length": 32, "charset": "alphanumeric" },
        }));
        assert!(spec_of(TypedKind::Password, &full).is_ok());
        let short = record(serde_json::json!({ "type": "password", "options": { "length": 32 } }));
        let error = spec_of(TypedKind::Password, &short).unwrap_err();
        assert_eq!(
            error.code().as_str(),
            "safix::nix_schema_mismatch",
            "{error}"
        );
    }

    #[test]
    fn a_private_role_bound_for_a_public_output_is_a_schema_mismatch() {
        let outputs = ["tls".to_owned(), "tls-key".to_owned()];
        let kept =
            x509(&serde_json::json!({ "tls-key": { "secret": true, "output": "private_key" } }));
        assert!(assemble("tls", &kept, &outputs, &minted()).is_ok());
        let published =
            x509(&serde_json::json!({ "tls-key": { "secret": false, "output": "private_key" } }));
        let error = assemble("tls", &published, &outputs, &minted())
            .err()
            .expect("a private role reached a public output");
        assert_eq!(
            error.code().as_str(),
            "safix::nix_schema_mismatch",
            "{error}"
        );
    }

    #[test]
    fn a_role_the_type_does_not_have_is_a_schema_mismatch() {
        let outputs = ["tls".to_owned(), "tls-pub".to_owned()];
        let unknown =
            x509(&serde_json::json!({ "tls-pub": { "secret": false, "output": "public" } }));
        let mut minted = minted();
        minted
            .roles
            .push(("public", Zeroizing::new(b"public".to_vec())));
        let error = assemble("tls", &unknown, &outputs, &minted)
            .err()
            .expect("a role x509_identity does not have was handed on");
        assert_eq!(
            error.code().as_str(),
            "safix::nix_schema_mismatch",
            "{error}"
        );
    }
}
