//! `jwk_private_key`: a key `ssh-keygen` wrote, re-encoded as a JSON Web Key.
//!
//! Ed25519 and P-256 come from the OpenSSH private key format, RSA from
//! PKCS#1, because PKCS#1 carries the CRT parameters `dp`, `dq` and `qi` that
//! RFC 7518 §6.3.2 requires once `p` and `q` are stated, and the OpenSSH format
//! omits two of them. No arithmetic is done on any key here: every member is a
//! field the tool already wrote, moved into JSON.
//!
//! The private JWK carries its public members, `use = "sig"` and `key_ops =
//! ["sign"]`; the `public` role is the same JWK without the private members
//! and with `key_ops = ["verify"]`. The members are written in one fixed order,
//! as one line with no trailing newline.

use std::path::Path;

use zeroize::Zeroizing;

use super::Minted;
use super::options::Algorithm;
use super::ssh::{mismatch, write_key};
use super::tools::Tool;
use crate::error::Result;
use crate::openssh_key::{PublicKey, private_key};

/// Unpadded base64url of `bytes`, appended to `out`.
fn push_base64url(out: &mut Vec<u8>, bytes: &[u8]) {
    let encoded = Zeroizing::new(crate::base64::encode_unpadded(bytes).into_bytes());
    out.extend(encoded.iter().map(|byte| match byte {
        b'+' => b'-',
        b'/' => b'_',
        other => *other,
    }));
}

/// One JSON member, `"name":"<base64url of bytes>"`.
fn member(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(if out.is_empty() { b'{' } else { b',' });
    out.push(b'"');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"\":\"");
    push_base64url(out, bytes);
    out.push(b'"');
}

/// One JSON member whose value is literal JSON text.
fn literal(out: &mut Vec<u8>, name: &str, json: &str) {
    out.push(if out.is_empty() { b'{' } else { b',' });
    out.push(b'"');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"\":");
    out.extend_from_slice(json.as_bytes());
}

/// The members every JWK here ends with.
fn tail(out: &mut Vec<u8>, alg: &str, operation: &str, kid: Option<&str>) {
    literal(out, "alg", &json_string(alg));
    literal(out, "use", "\"sig\"");
    literal(out, "key_ops", &format!("[{}]", json_string(operation)));
    if let Some(kid) = kid {
        literal(out, "kid", &json_string(kid));
    }
    out.push(b'}');
}

fn json_string(text: &str) -> String {
    serde_json::Value::String(text.to_owned()).to_string()
}

/// A private JWK and its public counterpart.
///
/// # Errors
///
/// What `ssh-keygen` and its self-check report, and
/// [`crate::Error::TypedGeneratorMismatch`] when the key it wrote cannot be
/// read or disagrees with its public line.
pub(crate) fn jwk(
    tool: &Tool,
    generator: &str,
    work: &Path,
    algorithm: Algorithm,
    kid: Option<&str>,
) -> Result<Minted> {
    let pem = matches!(algorithm, Algorithm::Rsa(_));
    let written = write_key(tool, generator, work, algorithm, pem, "")?;
    let capacity = written.private.len().saturating_mul(2);
    let mut private = Zeroizing::new(Vec::with_capacity(capacity));
    let mut public = Vec::with_capacity(capacity);

    match algorithm {
        Algorithm::Ed25519 | Algorithm::P256 => {
            let key =
                private_key(&written.private).ok_or_else(|| mismatch(generator, "primary"))?;
            if key.public != written.key {
                return Err(mismatch(generator, "public"));
            }
            let alg = match &key.public {
                PublicKey::Ed25519(point) => {
                    for out in [&mut *private, &mut public] {
                        literal(out, "kty", "\"OKP\"");
                        literal(out, "crv", "\"Ed25519\"");
                        member(out, "x", point);
                    }
                    "Ed25519"
                }
                PublicKey::P256(point) => {
                    let (x, y) = point
                        .get(1..)
                        .and_then(|coordinates| coordinates.split_at_checked(32))
                        .ok_or_else(|| mismatch(generator, "public"))?;
                    for out in [&mut *private, &mut public] {
                        literal(out, "kty", "\"EC\"");
                        literal(out, "crv", "\"P-256\"");
                        member(out, "x", x);
                        member(out, "y", y);
                    }
                    "ES256"
                }
                PublicKey::Rsa { .. } => return Err(mismatch(generator, "primary")),
            };
            member(&mut private, "d", &key.secret);
            tail(&mut private, alg, "sign", kid);
            tail(&mut public, alg, "verify", kid);
        }
        Algorithm::Rsa(_) => {
            let der = crate::der::pem(&written.private, "RSA PRIVATE KEY")
                .ok_or_else(|| mismatch(generator, "primary"))?;
            let key =
                crate::der::rsa_private_key(&der).ok_or_else(|| mismatch(generator, "primary"))?;
            if written.key
                != (PublicKey::Rsa {
                    e: key.e.clone(),
                    n: key.n.clone(),
                })
            {
                return Err(mismatch(generator, "public"));
            }
            for out in [&mut *private, &mut public] {
                literal(out, "kty", "\"RSA\"");
                member(out, "n", &key.n);
                member(out, "e", &key.e);
            }
            member(&mut private, "d", &key.d);
            member(&mut private, "p", &key.p);
            member(&mut private, "q", &key.q);
            member(&mut private, "dp", &key.dp);
            member(&mut private, "dq", &key.dq);
            member(&mut private, "qi", &key.qi);
            tail(&mut private, "RS256", "sign", kid);
            tail(&mut public, "RS256", "verify", kid);
        }
    }
    Ok(Minted {
        primary: private,
        roles: vec![("public", Zeroizing::new(public))],
    })
}

#[cfg(test)]
mod tests {
    use super::{literal, member, push_base64url, tail};

    #[test]
    fn base64url_has_no_padding_and_its_own_alphabet() {
        let mut out = Vec::new();
        push_base64url(&mut out, &[0xfb, 0xff]);
        assert_eq!(out, b"-_8");
    }

    #[test]
    fn members_are_written_in_order_as_one_object() {
        let mut out = Vec::new();
        literal(&mut out, "kty", "\"OKP\"");
        member(&mut out, "x", &[0, 1]);
        tail(&mut out, "Ed25519", "sign", Some("a\"b"));
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            parsed.get("kid").and_then(serde_json::Value::as_str),
            Some("a\"b")
        );
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"kty":"OKP","x":"AAE","alg":"Ed25519","use":"sig","key_ops":["sign"],"kid":"a\"b"}"#
        );
    }
}
