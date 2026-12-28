//! `fallback`: the stores an entry is read from at delivery when safix holds
//! no value for it.
//!
//! A declaration names store targets and nothing else, so the address is the
//! one a mapping of that target already declares, hand-written or expanded
//! from a mirror. [`annotate`] finds that mapping for every entry naming one
//! and writes it on the placement; an entry naming none keeps the placement it
//! has without this module.
//!
//! The nix half is `modules/flake/safix/fallback.nix`.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::merge::{Custody, Declarations, Effective, Storing};
use super::names;
use crate::target_report::StoreTarget;
use crate::{Error, Result};

/// The words of the four targets [`StoreTarget`] does not carry, and the
/// attribute each is projected under.
const FIRST: [(&str, &str); 4] = [
    ("keepassxc", "keepassxc"),
    ("pass", "pass"),
    ("bitwarden", "bitwarden"),
    ("1password", "onepassword"),
];

/// Why a store may not be named, or nothing where it may.
///
/// A store may be named when an answer that an item is not there cannot also
/// mean that the item is there and withheld, because the next store is asked,
/// or the entry's default delivered, on that answer alone; and when nothing the
/// repository holds decides who is sent the operator's session, beyond the
/// declared host [`crate::deliver`] holds to the operator's own.
fn withheld(word: &str) -> Option<&'static str> {
    if word == "bitwarden" {
        return Some(
            "bw lists only the collections this account was granted, and leaves the others out without saying so",
        );
    }
    match StoreTarget::of(word)? {
        StoreTarget::SecretService => {
            Some("a search of a locked or unreachable collection can answer with no item")
        }
        StoreTarget::LastPass => Some(
            "lpass lists a restricted shared folder without the items this account may not see",
        ),
        StoreTarget::ProtonPass => {
            Some("pass-cli lists what it was granted and does not say what it left out")
        }
        StoreTarget::Dashlane => {
            Some("dcli answers from its local copy and does not say what it left out")
        }
        StoreTarget::Bws => Some(
            "bws lists only the secrets its access token was granted, and leaves the others out without saying so",
        ),
        StoreTarget::Passbolt => Some(
            "passbolt answers for a resource this account may not open as for one that does not exist",
        ),
        StoreTarget::Keeper => Some(
            "Keeper Commander answers for a record that is not shared with this account as for one that does not exist",
        ),
        StoreTarget::Gopass => {
            Some("gopass lists the stores it has mounted and does not say that one is missing")
        }
        StoreTarget::ScalewaySecretManager => {
            Some("scw is asked for a listing filtered by name, which does not say what it left out")
        }
        StoreTarget::Infisical => Some(
            "infisical prints nothing for a name its token may not read, as for one that does not exist",
        ),
        StoreTarget::Fly => Some("Fly.io never returns a stored value"),
        StoreTarget::Cloudflare => Some("Cloudflare Secrets Store never returns a stored value"),
        StoreTarget::CloudflareWorker => Some("Cloudflare never returns a Worker's secret"),
        StoreTarget::Vercel => Some("Vercel never returns a sensitive variable"),
        StoreTarget::SopsFile => Some(
            "a SOPS file names the key services that open it, and sops would take your cloud session to the ones the file chose",
        ),
        // Its "not found" would do: GitLab judges access first and has words of
        // its own for a variable that is not there.
        StoreTarget::Gitlab => Some(
            "the repository names the GitLab instance your token is sent to, and curl reads no setting of yours that names it",
        ),
        StoreTarget::AgeDotenv
        | StoreTarget::Passage
        | StoreTarget::Ejson
        | StoreTarget::Kubernetes
        | StoreTarget::MacosKeychain
        | StoreTarget::Setec
        | StoreTarget::OpenBao
        | StoreTarget::HashicorpVault
        | StoreTarget::AwsSecretsManager
        | StoreTarget::AwsParameterStore
        | StoreTarget::GoogleSecretManager
        | StoreTarget::AzureKeyVault
        | StoreTarget::Doppler
        | StoreTarget::Heroku => None,
    }
}

/// Every word `fallback` accepts, in the order the targets are read.
fn admitted() -> impl Iterator<Item = &'static str> {
    FIRST
        .iter()
        .map(|(word, _)| *word)
        .chain(StoreTarget::ALL.iter().map(|target| target.word()))
        .filter(|word| withheld(word).is_none())
}

/// The mappings of one target, as projected.
fn mappings<'s>(stores: &'s BTreeMap<&'static str, Value>, word: &str) -> &'s [Value] {
    let record = match FIRST.iter().find(|(first, _)| *first == word) {
        Some((_, attribute)) => stores.get(attribute),
        None => stores.get("stores").and_then(|stores| stores.get(word)),
    };
    record
        .and_then(|record| record.get("mappings"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text<'v>(value: &'v Value, field: &str) -> &'v str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

/// Where a value is stored: two placements that agree on it are one value.
fn stored(placements: &Value, user: &str, name: &str) -> Option<(String, String)> {
    let placement = placements.get(user)?.get(name)?;
    Some((
        text(placement, "file").to_owned(),
        text(placement, "key").to_owned(),
    ))
}

/// What `fallback` says of one entry whatever its holder.
fn words(one: &Effective, storing: &Storing, minted: bool) -> std::result::Result<(), String> {
    if minted || one.generating.is_some() {
        return Err("sets `fallback` on a generated entry, which safix generate fills".to_owned());
    }
    if storing.intermediary {
        return Err("sets `fallback` on an intermediary, which is never delivered".to_owned());
    }
    for (index, word) in storing.fallback.iter().enumerate() {
        if storing.fallback.iter().take(index).any(|seen| seen == word) {
            return Err(format!("`fallback` names '{word}' twice"));
        }
        if let Some(reason) = withheld(word) {
            return Err(format!(
                "`fallback` names '{word}', which no missing value is read from: {reason}"
            ));
        }
        if !admitted().any(|known| known == word) {
            return Err(format!(
                "`fallback` names '{word}', which is not one of {}",
                admitted().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    Ok(())
}

struct Judge<'a> {
    file: &'a str,
    placements: &'a Value,
    stores: &'a BTreeMap<&'static str, Value>,
}

impl Judge<'_> {
    /// The mapping `word` reads `owner`'s `name` through, or why there is none.
    fn mapping(&self, word: &str, owner: &str, name: &str) -> std::result::Result<String, String> {
        let wanted = stored(self.placements, owner, name);
        let mapped: Vec<&Value> = mappings(self.stores, word)
            .iter()
            .filter(|mapping| {
                let side = mapping.get("safix").unwrap_or(&Value::Null);
                stored(self.placements, text(side, "user"), text(side, "name")) == wanted
            })
            .collect();
        let reading: Vec<&str> = mapped
            .iter()
            .filter(|mapping| {
                let mode = text(mapping, "mode");
                mode == "two-way" || mode.ends_with("-to-safix")
            })
            .map(|mapping| text(mapping, "id"))
            .collect();
        match (reading.as_slice(), mapped.first()) {
            ([one], _) => Ok((*one).to_owned()),
            ([], None) => Err(format!(
                "`fallback` names '{word}', and no {word} mapping covers {owner}'s '{name}'; map it with mode {word}-to-safix or two-way"
            )),
            ([], Some(mapping)) => Err(format!(
                "`fallback` names '{word}', and its mapping '{}' of {owner}'s '{name}' is {}, which never reads the store; the mode has to be {word}-to-safix or two-way",
                text(mapping, "id"),
                text(mapping, "mode"),
            )),
            (several, _) => Err(format!(
                "`fallback` names '{word}', and several of its mappings could answer for {owner}'s '{name}': {}",
                several.join(", ")
            )),
        }
    }

    fn invalid(&self, profile: &str, one: &Effective, rule: String) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: format!("[profiles.{profile}.{}]", one.key),
            rule,
        }
    }
}

/// Write on every placement whose entry declares a `fallback` the target and
/// the mapping of each store it names, in order.
///
/// # Errors
///
/// `safix::declaration_invalid` for a word that is no store or a store that
/// may not be named, one named twice, one with no mapping that reads this
/// entry or several, and a `fallback` on a generated or intermediary entry.
pub(crate) fn annotate(
    declarations: &Declarations,
    placements: &mut Value,
    stores: &BTreeMap<&'static str, Value>,
) -> Result<()> {
    let mut found: Vec<(String, String, Value)> = Vec::new();
    let judge = Judge {
        file: &declarations.file,
        placements,
        stores,
    };
    for (profile, entries) in &declarations.profiles {
        for (entry, one) in entries {
            let Some(storing) = one
                .storing
                .as_ref()
                .filter(|storing| !storing.fallback.is_empty())
            else {
                continue;
            };
            // A `prompt` table projects a generator, and no store is pulled onto
            // a generated entry, so there is no mapping it could name.
            let minted = one.asking.as_ref().is_some_and(|asking| asking.table)
                || entries.values().any(|other| {
                    other
                        .generating
                        .as_ref()
                        .is_some_and(|generating| generating.written.files.contains_key(entry))
                });
            words(one, storing, minted).map_err(|rule| judge.invalid(profile, one, rule))?;
            let name = names::placement_name(entry, profile);
            // A grantee's placement is the owner's value, so the owner's
            // mapping answers for both.
            let owners: Vec<(String, String)> = match &storing.custody {
                Custody::Held {
                    holder,
                    shared_with,
                } => std::iter::once(holder)
                    .chain(shared_with)
                    .map(|user| (user.clone(), holder.clone()))
                    .collect(),
                Custody::Carried { carriers, .. } => carriers
                    .iter()
                    .map(|carrier| (carrier.clone(), carrier.clone()))
                    .collect(),
            };
            for (user, owner) in owners {
                let mut resolved = Vec::with_capacity(storing.fallback.len());
                for word in &storing.fallback {
                    let mapping = judge
                        .mapping(word, &owner, &name)
                        .map_err(|rule| judge.invalid(profile, one, rule))?;
                    resolved.push(json!({ "target": word, "mapping": mapping }));
                }
                found.push((user, name.clone(), Value::Array(resolved)));
            }
        }
    }
    for (user, name, fallback) in found {
        if let Some(placement) = placements
            .get_mut(&user)
            .and_then(|held| held.get_mut(&name))
            .and_then(Value::as_object_mut)
        {
            placement.insert("fallback".to_owned(), fallback);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The editor schema offers the stores this module accepts, and
    /// `checks.safix-declaration-file-agreement` holds the nix half to the
    /// same list.
    #[test]
    fn the_editor_schema_offers_every_store_that_may_be_named() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../../schema/declaration-file.schema.json"
        ))
        .unwrap();
        assert_eq!(
            schema.pointer("/$defs/fallback/items/enum"),
            Some(&json!(admitted().collect::<Vec<_>>()))
        );
    }

    #[test]
    fn a_store_that_is_no_target_has_no_reason_of_its_own() {
        assert_eq!(withheld("clan"), None);
        assert!(!admitted().any(|word| word == "clan"));
    }
}
