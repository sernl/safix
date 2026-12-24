//! The answers three tools' credential protocols expect, built from a
//! delivery.
//!
//! Each tool already names its credentials by environment variable, and a
//! credential command reads the selected entries delivered under those names,
//! so one declaration serves both `safix run -- <tool>` and the tool's own
//! helper protocol:
//!
//! - AWS `credential_process`, version 1: `AWS_ACCESS_KEY_ID` and
//!   `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` when one is delivered.
//! - Cargo's credential provider protocol, version 1: `CARGO_REGISTRY_TOKEN`
//!   for crates.io and `CARGO_REGISTRIES_<NAME>_TOKEN` for the registry
//!   configured as `<name>`.
//! - Terraform's credentials helper protocol: `TF_TOKEN_<host>`, the host
//!   spelled as Terraform spells it in that variable.
//!
//! Every answer is built whole in a buffer that zeroes itself, so a value a
//! protocol cannot carry is refused before any byte is written.

use zeroize::Zeroizing;

use crate::error::{Error, Result};

use super::{Delivery, Value};

/// The access key, which AWS requires.
pub const AWS_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
/// The secret key, which AWS requires.
pub const AWS_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
/// A session token, for temporary credentials.
pub const AWS_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";

/// crates.io's index, as Cargo names it in a request.
const CRATES_IO_INDEXES: &[&str] = &[
    "https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// The UTF-8 bytes of the value delivered under `variable`, if one is.
fn text_of(
    delivery: &Delivery,
    variable: &str,
    protocol: &'static str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(one) = delivery
        .delivered
        .iter()
        .find(|one| one.variable == variable)
    else {
        return Ok(None);
    };
    let Value::Inline(secret) = &one.value else {
        return Err(Error::PathNotDeliverable {
            entry: one.entry.clone(),
        });
    };
    if !secret.is_utf8() {
        return Err(Error::ValueNotRepresentable {
            entry: one.entry.clone(),
            format: protocol,
            reason: "the protocol carries a credential as a JSON string, which holds UTF-8 \
                     text only",
        });
    }
    Ok(Some(Zeroizing::new(secret.expose().to_vec())))
}

/// `"<value>"`, escaped as JSON escapes it, appended to `out`.
fn string(out: &mut Zeroizing<Vec<u8>>, text: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(&super::redact::json_escaped(text));
    out.push(b'"');
}

/// A buffer large enough that appending these values never reallocates it.
fn buffer(values: &[&Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    let room = values
        .iter()
        .map(|value| value.len().saturating_mul(6))
        .fold(256_usize, usize::saturating_add);
    Zeroizing::new(Vec::with_capacity(room))
}

/// The JSON AWS `credential_process` version 1 reads from standard output.
///
/// # Errors
///
/// [`Error::CredentialVariableMissing`] when the access key or the secret key
/// is not delivered, and [`Error::ValueNotRepresentable`] for a value that is
/// not UTF-8.
pub fn aws(delivery: &Delivery) -> Result<Zeroizing<Vec<u8>>> {
    let access = text_of(delivery, AWS_ACCESS_KEY_ID, "aws")?;
    let secret = text_of(delivery, AWS_SECRET_ACCESS_KEY, "aws")?;
    let session = text_of(delivery, AWS_SESSION_TOKEN, "aws")?;
    let (Some(access), Some(secret)) = (access, secret) else {
        return Err(Error::CredentialVariableMissing {
            protocol: "aws",
            variables: vec![
                AWS_ACCESS_KEY_ID.to_owned(),
                AWS_SECRET_ACCESS_KEY.to_owned(),
            ],
        });
    };
    let mut out = buffer(&[&access, &secret]);
    if let Some(session) = &session {
        out.reserve(session.len().saturating_mul(6).saturating_add(32));
    }
    out.extend_from_slice(b"{\"Version\":1,\"AccessKeyId\":");
    string(&mut out, &access);
    out.extend_from_slice(b",\"SecretAccessKey\":");
    string(&mut out, &secret);
    if let Some(session) = &session {
        out.extend_from_slice(b",\"SessionToken\":");
        string(&mut out, session);
    }
    out.extend_from_slice(b"}\n");
    Ok(out)
}

/// The variable a Cargo registry's token is delivered under: crates.io's, or
/// the one Cargo itself reads for a registry configured by name. `None` for a
/// registry Cargo names only by its index.
#[must_use]
pub fn cargo_variable(index_url: &str, name: Option<&str>) -> Option<String> {
    if name == Some("crates-io") || CRATES_IO_INDEXES.contains(&index_url) {
        return Some("CARGO_REGISTRY_TOKEN".to_owned());
    }
    let name = name?;
    let spelled: String = name
        .chars()
        .map(|character| match character {
            '-' => '_',
            other => other.to_ascii_uppercase(),
        })
        .collect();
    spelled
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
        .then(|| format!("CARGO_REGISTRIES_{spelled}_TOKEN"))
}

/// Cargo's answer to a `get` request: the token, cached for Cargo's session,
/// or `not-found` when none is delivered under `variable`.
///
/// # Errors
///
/// [`Error::ValueNotRepresentable`] for a token that is not UTF-8.
pub fn cargo_get(delivery: &Delivery, variable: &str) -> Result<Zeroizing<Vec<u8>>> {
    let Some(token) = text_of(delivery, variable, "cargo")? else {
        return Ok(Zeroizing::new(CARGO_NOT_FOUND.to_vec()));
    };
    let mut out = buffer(&[&token]);
    out.extend_from_slice(b"{\"Ok\":{\"kind\":\"get\",\"token\":");
    string(&mut out, &token);
    out.extend_from_slice(b",\"cache\":\"session\",\"operation_independent\":true}}\n");
    Ok(out)
}

/// Cargo's `not-found` answer.
pub const CARGO_NOT_FOUND: &[u8] = b"{\"Err\":{\"kind\":\"not-found\"}}\n";

/// Cargo's answer to a request safix does not serve: `login` and `logout`
/// write and remove a token, and safix stores a value only through `set`.
pub const CARGO_NOT_SUPPORTED: &[u8] = b"{\"Err\":{\"kind\":\"operation-not-supported\"}}\n";

/// The variable Terraform reads a host's token from: `TF_TOKEN_` and the host
/// with each `.` written `_` and each `-` written `__`. `None` for a host that
/// variable cannot name: one with a port, or with a character outside ASCII
/// letters, digits, `.` and `-`.
#[must_use]
pub fn terraform_variable(host: &str) -> Option<String> {
    if host.is_empty()
        || !host
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
    {
        return None;
    }
    let spelled: String = host
        .to_ascii_lowercase()
        .chars()
        .flat_map(|character| match character {
            '.' => vec!['_'],
            '-' => vec!['_', '_'],
            other => vec![other],
        })
        .collect();
    Some(format!("TF_TOKEN_{spelled}"))
}

/// Terraform's answer to `get`: `{"token":"…"}`, or `{}` when no token is
/// delivered under `variable`.
///
/// # Errors
///
/// [`Error::ValueNotRepresentable`] for a token that is not UTF-8.
pub fn terraform_get(delivery: &Delivery, variable: &str) -> Result<Zeroizing<Vec<u8>>> {
    let Some(token) = text_of(delivery, variable, "terraform")? else {
        return Ok(Zeroizing::new(b"{}\n".to_vec()));
    };
    let mut out = buffer(&[&token]);
    out.extend_from_slice(b"{\"token\":");
    string(&mut out, &token);
    out.extend_from_slice(b"}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deliver::{Delivered, Files};
    use crate::secret::Secret;

    fn delivery(pairs: &[(&str, &[u8])]) -> Delivery {
        Delivery {
            delivered: pairs
                .iter()
                .map(|(variable, bytes)| Delivered {
                    entry: variable.to_ascii_lowercase(),
                    variable: (*variable).to_owned(),
                    value: Value::Inline(Secret::read_from(&mut &bytes[..]).expect("reads")),
                })
                .collect(),
            withheld: Vec::new(),
            files: Files::Refused,
            components: Vec::new(),
            masked: Vec::new(),
        }
    }

    #[test]
    fn aws_reads_the_three_variables_and_escapes_them() {
        let answer = aws(&delivery(&[
            ("AWS_ACCESS_KEY_ID", b"AKIAEXAMPLE"),
            ("AWS_SECRET_ACCESS_KEY", b"se\"cret\\/key\n"),
            ("AWS_SESSION_TOKEN", b"session"),
        ]))
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "Version": 1,
                "AccessKeyId": "AKIAEXAMPLE",
                "SecretAccessKey": "se\"cret\\/key\n",
                "SessionToken": "session",
            })
        );
        let without = aws(&delivery(&[
            ("AWS_ACCESS_KEY_ID", b"AKIAEXAMPLE"),
            ("AWS_SECRET_ACCESS_KEY", b"secret"),
        ]))
        .unwrap();
        assert_eq!(
            without.as_slice(),
            b"{\"Version\":1,\"AccessKeyId\":\"AKIAEXAMPLE\",\"SecretAccessKey\":\"secret\"}\n"
        );
    }

    #[test]
    fn aws_without_a_secret_key_is_refused() {
        let refused = aws(&delivery(&[("AWS_ACCESS_KEY_ID", b"AKIAEXAMPLE")])).unwrap_err();
        assert_eq!(
            refused.code().as_str(),
            "safix::credential_variable_missing"
        );
    }

    #[test]
    fn a_token_that_is_not_text_is_refused_for_every_protocol() {
        let binary = delivery(&[
            ("AWS_ACCESS_KEY_ID", b"\xff"),
            ("AWS_SECRET_ACCESS_KEY", b"x"),
            ("CARGO_REGISTRY_TOKEN", b"\xff"),
            ("TF_TOKEN_example_com", b"\xff"),
        ]);
        for refused in [
            aws(&binary).unwrap_err(),
            cargo_get(&binary, "CARGO_REGISTRY_TOKEN").unwrap_err(),
            terraform_get(&binary, "TF_TOKEN_example_com").unwrap_err(),
        ] {
            assert_eq!(refused.code().as_str(), "safix::value_not_representable");
        }
    }

    #[test]
    fn cargo_names_registries_as_cargo_does() {
        assert_eq!(
            cargo_variable("sparse+https://index.crates.io/", None).as_deref(),
            Some("CARGO_REGISTRY_TOKEN")
        );
        assert_eq!(
            cargo_variable("sparse+https://example.com/index/", Some("my-registry")).as_deref(),
            Some("CARGO_REGISTRIES_MY_REGISTRY_TOKEN")
        );
        assert_eq!(
            cargo_variable("sparse+https://example.com/index/", None),
            None
        );
        let answer = cargo_get(
            &delivery(&[("CARGO_REGISTRY_TOKEN", b"cio-token")]),
            "CARGO_REGISTRY_TOKEN",
        )
        .unwrap();
        assert_eq!(
            answer.as_slice(),
            b"{\"Ok\":{\"kind\":\"get\",\"token\":\"cio-token\",\"cache\":\"session\",\
              \"operation_independent\":true}}\n"
        );
        assert_eq!(
            cargo_get(&delivery(&[]), "CARGO_REGISTRY_TOKEN")
                .unwrap()
                .as_slice(),
            CARGO_NOT_FOUND
        );
    }

    #[test]
    fn terraform_names_hosts_as_its_environment_variables_do() {
        assert_eq!(
            terraform_variable("app.terraform.io").as_deref(),
            Some("TF_TOKEN_app_terraform_io")
        );
        assert_eq!(
            terraform_variable("tf-registry.Example.com").as_deref(),
            Some("TF_TOKEN_tf__registry_example_com")
        );
        assert_eq!(terraform_variable("localhost:8443"), None);
        assert_eq!(terraform_variable("bücher.example"), None);
        assert_eq!(
            terraform_get(
                &delivery(&[("TF_TOKEN_app_terraform_io", b"tf-token")]),
                "TF_TOKEN_app_terraform_io"
            )
            .unwrap()
            .as_slice(),
            b"{\"token\":\"tf-token\"}\n"
        );
        assert_eq!(
            terraform_get(&delivery(&[]), "TF_TOKEN_app_terraform_io")
                .unwrap()
                .as_slice(),
            b"{}\n"
        );
    }
}
