//! What the Google, Azure and Scaleway backends share: one run of the store's
//! command-line client with its refusals worded, a payload out of base64, and
//! the read-back that ends every write.

use std::path::PathBuf;

use zeroize::Zeroizing;

use super::{StoreTarget, json, process};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The suffix of the companion secret on these stores.
///
/// A hyphen rather than the dot the other stores use: Google Secret Manager
/// and Azure Key Vault admit no dot in a name. The same string
/// `modules/flake/safix/cloud-secret-stores.nix` reserves.
pub(crate) const STATE_SUFFIX: &str = "-safix-sync-state";

/// One store's command-line client.
pub(super) struct Client {
    pub(super) kind: StoreTarget,
    /// The variable naming another program to run.
    pub(super) variable: &'static str,
    pub(super) program: PathBuf,
    /// Switches the client runs with, never a value or a credential.
    pub(super) environment: &'static [(&'static str, &'static str)],
    /// The command the operator runs to authenticate.
    pub(super) remedy: String,
    /// What the client says when it holds no credential the service accepts.
    pub(super) signed_out: &'static [&'static str],
    /// How a refusal begins that goes on to quote the credential the client is
    /// configured with, where the client has one.
    pub(super) quotes_a_credential: Option<&'static str>,
}

impl Client {
    pub(super) fn run(&self, arguments: &[String], body: Option<&[u8]>) -> Result<process::Answer> {
        let mut answer = process::run(
            self.kind.word(),
            self.variable,
            &self.program,
            arguments,
            self.environment,
            body,
        )?;
        if let Some(said) = self.quotes_a_credential
            && answer.stderr.contains(said)
        {
            answer.stderr = format!("{said} (the message quotes the key, so the rest is left out)");
        }
        Ok(answer)
    }

    /// The answer to a question about `address`, or none where the client says
    /// one of `absent`.
    pub(super) fn ask(
        &self,
        address: &str,
        arguments: &[String],
        absent: &[&str],
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let answer = self.run(arguments, None)?;
        if answer.success {
            return Ok(Some(answer.stdout));
        }
        if absent.iter().any(|said| answer.stderr.contains(said)) {
            return Ok(None);
        }
        Err(self.failed(address, arguments, answer.stderr))
    }

    /// Run a write with `value` on standard input, `taken` being what the
    /// service says when another writer created the name first.
    pub(super) fn send(
        &self,
        address: &str,
        arguments: &[String],
        value: &Secret,
        taken: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut body = Zeroizing::new(Vec::with_capacity(value.len()));
        value
            .write_to(&mut *body)
            .map_err(|cause| Error::SecretRead { cause })?;
        let answer = self.run(arguments, Some(&body))?;
        if answer.success {
            return Ok(answer.stdout);
        }
        if taken.iter().any(|said| answer.stderr.contains(said)) {
            return Err(self.moved(address));
        }
        Err(self.failed(address, arguments, answer.stderr))
    }

    pub(super) fn signed_out(&self, output: String) -> Error {
        Error::SecretStoreSignedOut {
            target: self.kind.word(),
            remedy: self.remedy.clone(),
            output,
        }
    }

    pub(super) fn failed(&self, address: &str, arguments: &[String], output: String) -> Error {
        if self.signed_out.iter().any(|said| output.contains(said)) {
            return self.signed_out(output);
        }
        Error::SecretStoreCommandFailed {
            target: self.kind.word(),
            address: address.to_owned(),
            arguments: arguments.join(" "),
            output,
        }
    }

    pub(super) fn unreadable(&self, address: &str, reason: impl Into<String>) -> Error {
        Error::SecretStoreAnswerUnreadable {
            target: self.kind.word(),
            address: address.to_owned(),
            reason: reason.into(),
        }
    }

    pub(super) fn moved(&self, address: &str) -> Error {
        Error::SecretStoreMoved {
            target: self.kind.word(),
            address: address.to_owned(),
        }
    }

    pub(super) fn ambiguous(&self, address: &str, matched: usize) -> Error {
        Error::SecretStoreAddressAmbiguous {
            target: self.kind.word(),
            address: address.to_owned(),
            matched,
        }
    }

    /// A setting the target cannot be addressed without.
    pub(super) fn required(
        kind: StoreTarget,
        setting: Option<&String>,
        name: &str,
    ) -> Result<String> {
        setting
            .cloned()
            .ok_or_else(|| Error::StoreDeclarationUnreadable {
                option: kind.option(),
                mapping: None,
                cause: format!(
                    "the target's `{name}` is null, and no secret is addressed without it"
                ),
            })
    }

    /// Refuse a value longer than the service stores, before a secret is
    /// created to hold it.
    pub(super) fn within(&self, address: &str, value: &Secret, limit: usize) -> Result<()> {
        if value.len() > limit {
            return Err(Error::SecretStoreValueTooLarge {
                target: self.kind.word(),
                address: address.to_owned(),
                limit,
            });
        }
        Ok(())
    }

    /// Compare what the store answers after a write with what was sent.
    pub(super) fn confirm(
        &self,
        address: &str,
        sent: &Secret,
        held: Option<&Secret>,
    ) -> Result<()> {
        if held.is_some_and(|held| held.equals(sent)) {
            return Ok(());
        }
        Err(Error::SecretStoreWriteUnverified {
            target: self.kind.word(),
            address: address.to_owned(),
        })
    }

    /// A string member that is not a value, such as a version's name.
    pub(super) fn named(&self, address: &str, answer: &[u8], path: &[&str]) -> Result<String> {
        json::text(answer, path)
            .map_err(|reason| self.unreadable(address, reason))?
            .map(|found| plain(&found))
            .ok_or_else(|| {
                self.unreadable(address, format!("the answer has no {}", path.join(".")))
            })
    }

    /// The members of a listing, which holds names and no value.
    pub(super) fn listing(&self, address: &str, answer: &[u8]) -> Result<Vec<serde_json::Value>> {
        serde_json::from_slice(answer).map_err(|cause| self.unreadable(address, cause.to_string()))
    }
}

/// Append `name=setting` where the setting is declared.
pub(super) fn flag(arguments: &mut Vec<String>, name: &str, setting: Option<&String>) {
    if let Some(setting) = setting {
        arguments.push(format!("{name}={setting}"));
    }
}

/// The payload a base64 member decodes to, or none where it is not base64.
pub(super) fn decoded(
    encoded: &Secret,
    decode: impl Fn(&[u8]) -> Option<Vec<u8>>,
) -> Option<Secret> {
    let mut text = Zeroizing::new(Vec::with_capacity(encoded.len()));
    encoded.write_to(&mut *text).ok()?;
    let bytes = Zeroizing::new(decode(&text)?);
    Secret::read_from(&mut bytes.as_slice()).ok()
}

/// An identifier read out of an answer, as an ordinary string.
fn plain(found: &Secret) -> String {
    let mut bytes = Zeroizing::new(Vec::new());
    if found.write_to(&mut *bytes).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(bytes: &[u8]) -> Secret {
        Secret::read_from(&mut &*bytes).unwrap()
    }

    #[test]
    fn a_payload_that_is_not_text_is_decoded_exactly_in_its_own_alphabet() {
        let bytes = value(b"\xfb\xef\xff\0\n");
        assert!(
            decoded(&value(b"--__AAo="), crate::base64::decode_url)
                .unwrap()
                .equals(&bytes)
        );
        assert!(
            decoded(&value(b"++//AAo="), crate::base64::decode_bytes)
                .unwrap()
                .equals(&bytes)
        );
        assert!(decoded(&value(b"--__AAo="), crate::base64::decode_bytes).is_none());
    }
}
