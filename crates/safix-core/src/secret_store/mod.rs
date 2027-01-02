//! Secret servers and cloud secret stores, as sync targets.
//!
//! A secret store here is a service that holds named secret values for
//! programs rather than for people: `OpenBao` and `HashiCorp` Vault's KV version 2
//! engine, and the managed stores of the cloud providers. Each is reached
//! through its own command-line client, the one an operator already
//! authenticated, and each is one [`Backend`]: how an address is read, how a
//! value is written, and how the store is listed. Everything a mapping's mode
//! decides is [`crate::converge`]'s, through the one [`Endpoint`]
//! implementation in this module, [`Store`].
//!
//! # What every backend holds to
//!
//! - A value reaches the client on standard input, or through a channel the
//!   client documents as reading a named file, given this process's standard
//!   input as that file; never in an argument vector or an environment
//!   variable. Each backend's header cites where its client documents the
//!   channel and what was measured.
//! - Nothing is deleted. No backend runs a delete, a destroy, an unset or a
//!   purge, and a store that keeps versions keeps every version a write
//!   superseded.
//! - safix never logs in and never holds the store's credential. A backend is
//!   opened by checking that the client is already authenticated, and a client
//!   that is not is refused with the command the operator runs.
//! - A write lands only on top of what this run's own read observed: through
//!   the store's check-and-set where it has one, otherwise through a recheck of
//!   the version immediately before the write.
//! - These stores carry a value and no field: a mapping declares no username,
//!   url, note or tag, so [`Capabilities`] declares every field unsupported.
//!
//! # Where a two-way agreement is remembered
//!
//! In a companion secret in the same store, beside the mapped one, named by
//! the backend under a suffix evaluation reserves. The companion is protected
//! by the same access policy as the secret it sits beside, which is why it is
//! preferred over a store's metadata or tags: those are commonly readable by
//! principals that cannot read values, and the memory is a salted hash of a
//! value, against which a guess can be tested.
//!
//! This is separate from sops: safix forces sops' own Vault and Azure Key Vault
//! key services off, and nothing here encrypts a safix file with a store's key.
//! A mapping here copies a value into another store, under
//! `docs/concepts/threat-model.md`'s "Values copied into another store".

pub mod aws;
pub mod azure;
mod cloud;
mod cloudflare;
pub(crate) mod cloudflare_worker;
mod create_only;
mod curl;
pub mod doppler;
mod fly;
pub(crate) mod gitlab;
pub mod google;
pub(crate) mod heroku;
pub mod infisical;
mod json;
mod process;
pub mod scaleway;
mod unconditional;
pub mod vault;
pub(crate) mod vercel;

pub(crate) use cloud::STATE_SUFFIX as CLOUD_STATE_SUFFIX;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::secret::Secret;
use crate::target_report::{Staged, StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// Open one target's store from its declaration, reading every mapping's
/// store half before the client is run.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] when the projection does not carry
/// the target's shape, and [`Store::open`]'s refusals.
pub(crate) fn open<'p>(
    target: StoreTarget,
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    match target {
        StoreTarget::Fly => return fly::open(declared),
        StoreTarget::Cloudflare => return cloudflare::open(declared),
        StoreTarget::Vercel => return vercel::open(declared),
        StoreTarget::CloudflareWorker => return cloudflare_worker::open(declared, progress),
        StoreTarget::Gitlab => return gitlab::open(declared),
        StoreTarget::Heroku => return heroku::open(declared),
        _ => {}
    }
    let location: Location = declared.settings(target)?;
    let addresses = declared
        .mappings
        .iter()
        .map(|mapping| {
            let side: Side = mapping.side(target)?;
            Ok((mapping.id.clone(), address_of(target, &side)))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut store = Store::open(target, &location)?;
    store.addresses = addresses;
    Ok(Box::new(store))
}

/// Where a store is: the target's settings. Each kind reads the members its
/// declaration has, and evaluation holds a declaration to them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    /// A server's address.
    #[serde(default)]
    pub address: Option<String>,
    /// A namespace on that server.
    #[serde(default)]
    pub namespace: Option<String>,
    /// The engine's mount point.
    #[serde(default)]
    pub mount: Option<String>,
    /// A cloud region.
    #[serde(default)]
    pub region: Option<String>,
    /// A named profile of the client's own configuration.
    #[serde(default)]
    pub profile: Option<String>,
    /// An endpoint replacing the service's own, such as a local emulator.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The prefix under which a listing looks for entries no mapping declares.
    #[serde(default)]
    pub prefix: Option<String>,
    /// A project, of a cloud or of the service itself.
    #[serde(default)]
    pub project: Option<String>,
    /// The location of a project's regional secrets.
    #[serde(default)]
    pub location: Option<String>,
    /// The account the client acts as.
    #[serde(default)]
    pub account: Option<String>,
    /// A key vault's name.
    #[serde(default)]
    pub vault: Option<String>,
    /// The subscription the client acts in.
    #[serde(default)]
    pub subscription: Option<String>,
    /// A Doppler config.
    #[serde(default)]
    pub config: Option<String>,
    /// An Infisical environment, by slug.
    #[serde(default)]
    pub environment: Option<String>,
    /// An Infisical folder.
    #[serde(default)]
    pub path: Option<String>,
}

/// The store half of a mapping.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    /// The secret's name or path in the store.
    pub name: String,
    /// The key inside the secret, where the store's secrets are maps.
    #[serde(default)]
    pub key: Option<String>,
    /// The path the name is under, where the store keeps the two apart.
    #[serde(default)]
    pub path: Option<String>,
}

/// The address one store half names, as reports and the backend spell it.
#[must_use]
pub fn address_of(target: StoreTarget, side: &Side) -> String {
    match target {
        StoreTarget::OpenBao | StoreTarget::HashicorpVault => vault::address(
            &side.name,
            side.key.as_deref().unwrap_or(vault::DEFAULT_KEY),
        ),
        StoreTarget::AwsSecretsManager
        | StoreTarget::AwsParameterStore
        | StoreTarget::GoogleSecretManager
        | StoreTarget::AzureKeyVault
        | StoreTarget::Doppler
        | StoreTarget::Infisical => side.name.clone(),
        StoreTarget::ScalewaySecretManager => scaleway::address(
            side.path.as_deref().unwrap_or(scaleway::DEFAULT_PATH),
            &side.name,
        ),
        other => unreachable!("{} is not a secret-store target", other.word()),
    }
}

/// What one store holds at one address.
pub(crate) struct Held {
    /// The value, or none where the secret is there without one.
    pub(crate) value: Option<Secret>,
}

/// One store kind's client, as the questions [`Store`] asks it.
pub(crate) trait Backend {
    /// Where the store is, for a report.
    fn location(&self) -> String;

    /// What the store holds at an address, or nothing where it holds no secret
    /// there.
    fn read(&self, address: &str) -> Result<Option<Held>>;

    /// Write a value at an address. The backend decides from what its own read
    /// observed whether the write creates or replaces, and refuses where the
    /// store moved since.
    fn write(&mut self, address: &str, value: &Secret) -> Result<()>;

    /// The companion address a two-way agreement is remembered at.
    fn companion(&self, address: &str) -> String;

    /// Whether a listed name is a companion.
    fn is_companion(&self, listed: &str) -> bool;

    /// The names the store holds under the declared prefix, as
    /// [`Backend::claimed`] spells what a mapping accounts for.
    fn list(&self) -> Result<Vec<String>>;

    /// The listed names one address accounts for.
    fn claimed(&self, address: &str) -> Vec<String>;

    /// [`Endpoint::vouch`], for a store whose client reports as missing a
    /// secret that is there.
    fn vouch(&self, _address: &str, _found: bool) -> Result<()> {
        Ok(())
    }

    /// `Endpoint::settle`, for a store whose writes are confirmed together.
    fn unconfirmed(&mut self) -> Vec<(String, Error)> {
        Vec::new()
    }

    /// [`StoreEndpoint::staged`], for a store whose writes wait to be deployed.
    fn staged(&self, _address: &str) -> Option<Staged> {
        None
    }

    /// [`Endpoint::withheld`], for a store that never returns a value.
    fn withheld(&self, _address: &str) -> Option<Error> {
        None
    }
}

/// One opened store, for the length of one run.
pub struct Store<'b> {
    kind: StoreTarget,
    backend: Box<dyn Backend + 'b>,
    /// Each declared mapping's address, by mapping name.
    addresses: BTreeMap<String, String>,
}

impl Store<'_> {
    /// Open one target's store: find its client and check it is
    /// authenticated.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreUnavailable`] when the client cannot be run,
    /// [`Error::SecretStoreSignedOut`] when it is not authenticated, and
    /// [`Error::SecretStoreCommandFailed`] for any other refusal.
    pub fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let backend: Box<dyn Backend> = match kind {
            StoreTarget::OpenBao | StoreTarget::HashicorpVault => {
                Box::new(vault::Kv::open(kind, location)?)
            }
            StoreTarget::AwsSecretsManager | StoreTarget::AwsParameterStore => {
                Box::new(aws::Aws::open(kind, location)?)
            }
            StoreTarget::GoogleSecretManager => Box::new(google::Google::open(kind, location)?),
            StoreTarget::AzureKeyVault => Box::new(azure::Azure::open(kind, location)?),
            StoreTarget::ScalewaySecretManager => {
                Box::new(scaleway::Scaleway::open(kind, location)?)
            }
            StoreTarget::Doppler => Box::new(doppler::Doppler::open(location)?),
            StoreTarget::Infisical => Box::new(infisical::Infisical::open(location)?),
            other => unreachable!("{} is not a secret-store target", other.word()),
        };
        Ok(Self {
            kind,
            backend,
            addresses: BTreeMap::new(),
        })
    }

    /// Where the store is, for a report.
    #[must_use]
    pub fn location(&self) -> String {
        self.backend.location()
    }

    /// Whether a listed name is safix's own record of a two-way agreement.
    #[must_use]
    pub fn is_companion(&self, listed: &str) -> bool {
        self.backend.is_companion(listed)
    }
}

impl StoreEndpoint for Store<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        // Every mapping's address was read when the store was opened; a
        // mapping that is not among them was not in the declaration.
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        self.backend.location()
    }

    fn is_companion(&self, address: &str) -> bool {
        self.backend.is_companion(address)
    }

    fn staged(&self, address: &str) -> Option<Staged> {
        self.backend.staged(address)
    }
}

impl Endpoint for Store<'_> {
    fn target(&self) -> &'static str {
        self.kind.word()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Unsupported,
            url: Channel::Unsupported,
            notes: Channel::Unsupported,
            tags: Channel::Unsupported,
            multiline: true,
        }
    }

    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        Ok(self.backend.read(address)?.map(|held| Reading {
            record: Record {
                value: held.value,
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        self.backend
            .read(&self.backend.companion(address))
            .ok()
            .flatten()
            .and_then(|held| held.value)
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        if self.kind == StoreTarget::OpenBao
            && record.value.as_ref().is_some_and(|value| !value.is_utf8())
        {
            return Err(Error::SecretStoreValueNotText {
                target: self.kind.word(),
                address: address.to_owned(),
            });
        }
        Ok(())
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = record.value.as_ref() else {
            return Err(Error::NoValueRead);
        };
        self.backend.write(address, value)?;
        match memory {
            Some(memory) => self.remember(address, memory, ResolvedFields::default()),
            None => Ok(()),
        }
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        let companion = self.backend.companion(address);
        // Read first, so the backend knows whether the companion is created or
        // replaced and on top of which version.
        self.backend.read(&companion)?;
        self.backend.write(&companion, memory)
    }

    fn list(&self) -> Result<Vec<String>> {
        self.backend.list()
    }

    fn claims(&self, address: &str) -> Vec<String> {
        let mut claimed = self.backend.claimed(address);
        claimed.extend(self.backend.claimed(&self.backend.companion(address)));
        claimed
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        Error::SecretStoreEntryAbsent {
            target: self.kind.word(),
            mapping: mapping.to_owned(),
            address: address.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn vouch(&self, address: &str, found: bool) -> Result<()> {
        self.backend.vouch(address, found)
    }

    fn withheld(&self, address: &str) -> Option<Error> {
        self.backend.withheld(address)
    }

    fn unconfirmed(&mut self) -> Vec<(String, Error)> {
        self.backend.unconfirmed()
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(
            error,
            Error::SecretStoreAnswerUnreadable { .. }
                | Error::SecretStoreAddressAmbiguous { .. }
                | Error::StoreUnusable { .. }
        )
    }

    fn failed(&self, address: &str, output: String) -> Error {
        Error::SecretStoreCommandFailed {
            target: self.kind.word(),
            address: address.to_owned(),
            arguments: String::from("<the safix write path>"),
            output,
        }
    }
}

/// The client one kind runs: the override variable's program, or the
/// client's own name on the path.
pub(crate) fn program(variable: &str, default: &str) -> PathBuf {
    crate::enroll::custody::named(variable, default)
}

/// Refuse a write whose read-back did not answer with the value sent.
///
/// # Errors
///
/// [`Error::SecretStoreWriteUnverified`] where `held` is anything else, or
/// nothing.
fn confirm(kind: StoreTarget, address: &str, sent: &Secret, held: Option<&Secret>) -> Result<()> {
    if held.is_some_and(|held| held.equals(sent)) {
        return Ok(());
    }
    Err(Error::SecretStoreWriteUnverified {
        target: kind.word(),
        address: address.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_names_the_key_only_where_the_store_has_keys() {
        let side = Side {
            name: String::from("app/db"),
            key: None,
            path: None,
        };
        assert_eq!(address_of(StoreTarget::OpenBao, &side), "app/db#value");
        assert_eq!(address_of(StoreTarget::AwsSecretsManager, &side), "app/db");
    }
}
