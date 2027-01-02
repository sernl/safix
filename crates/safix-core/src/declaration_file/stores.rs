//! The sync tables of a declaration file: `[keepassxc]`, `[pass]`,
//! `[bitwarden]`, `[onepassword]`, one table per target [`StoreTarget`] registers,
//! and `[mirrors]`, projected into the records
//! `safix sync` and `safix audit` read.
//!
//! The nix translator in `modules/flake/safix/declaration-file.nix` reads the
//! same tables into `flake.safix`, where the option types, the targets' rules
//! and `mirrors.nix` give the reference answer; this is the same answer without
//! nix, held to it by `checks.safix-declaration-file-agreement`. A mapping or
//! a mirror expansion that a target's rules refuse is refused here with
//! `safix::declaration_invalid`, because a declaration file has no flake check
//! to report it later.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::merge::Declarations;
use super::names;
use crate::bridge::RESERVED_MAPPING_WORDS;
use crate::endpoint::{Capabilities, Channel};
use crate::secret_service::STATE_ATTRIBUTE;
use crate::secret_store::gitlab;
use crate::secret_store::vercel;
use crate::target_report::StoreTarget;
use crate::{Error, Result};

/// The table mirrors are declared under, beside one table per target.
const MIRRORS: &str = "mirrors";

/// Whether a top-level table is one this module reads.
pub(crate) fn is_table(name: &str) -> bool {
    name == MIRRORS || targets().any(|target| target.table == name)
}

/// The suffix the companion of a two-way mapping's entry carries, on the
/// targets that keep the memory in a companion entry.
const STATE_SUFFIX: &str = ".safix-sync-state";

/// What one field of a target's own table, or of a mapping's far side, holds.
#[derive(Clone, Copy)]
enum Holds {
    /// A string that must be given.
    Required,
    /// A string, projected as null where the file leaves it out.
    Optional,
    /// A string with the default the target's nix option gives it.
    Default(&'static str),
    /// `true` or `false`, which is `false` where the file leaves it out.
    Flag,
    /// A table of strings under names of the declaration's own choosing, that
    /// must be given.
    Names,
    /// A table of further fields, projected as null where it is left out.
    Table(&'static [Field]),
    /// One of these words, projected as null where the file leaves it out.
    OneOf(&'static [&'static str]),
    /// An array of strings, empty where it is left out.
    Strings,
    /// An array of `of`'s words, `unset` where it is left out.
    SomeOf {
        of: &'static [&'static str],
        unset: &'static [&'static str],
    },
    /// A table of tables of further fields, under names of the declaration's
    /// own choosing, empty where it is left out.
    Named(&'static [Field]),
}

/// One field as a declaration file spells it and as the projection does.
struct Field {
    /// The key in the file, in snake case.
    name: &'static str,
    /// The attribute the nix option projects it under.
    projected: &'static str,
    holds: Holds,
}

const fn field(name: &'static str, holds: Holds) -> Field {
    Field {
        name,
        projected: name,
        holds,
    }
}

/// One store target as a declaration file declares it: the whole of what this
/// module knows about a target, so its table, its mappings, its mirror leg and
/// its refusals all follow from one of these.
///
/// The editor schema is held to it by
/// `the_editor_schema_describes_every_registered_target`, and the nix reader by
/// `checks.safix-declaration-file-agreement`.
struct Target {
    /// The table's name.
    table: &'static str,
    /// The option a flake declares it under.
    option: &'static str,
    /// The word its modes are spelled with.
    word: &'static str,
    /// The attribute a mapping's far side is declared under.
    side: &'static str,
    /// The target's own settings, beside `mappings`.
    settings: &'static [Field],
    /// The far side's address fields, beside `fields`.
    address: &'static [Field],
    /// The address a far side names, as the target's reports name it, from the
    /// target's settings and the far side as they are projected.
    names: fn(&Map<String, Value>, &Value) -> String,
    /// The address field whose value may not end in [`STATE_SUFFIX`], for a
    /// target that keeps the memory in a companion entry.
    companion: Option<&'static str>,
    /// Why the store would not take a far side, completing "which …", or
    /// nothing where it would.
    refuses: fn(&Value) -> Option<String>,
    /// The modes the store cannot honour, each with the reason, completing
    /// "because …".
    refused_modes: &'static [(&'static str, &'static str)],
    /// Why the target would not take a whole mapping, completing "which …", or
    /// nothing where it would: from the target's settings, the mapping and the
    /// roots safix stores under.
    mapping_refuses: MappingRefuses,
    /// Whether two far sides with different addresses still name something in
    /// common, which the store holds once.
    overlaps: fn(&Value, &Value) -> bool,
    /// What is wrong with the target's settings, each completing the option's
    /// name, given whether any mapping is declared.
    settings_refuse: fn(&Map<String, Value>, bool) -> Vec<String>,
    /// Whether the projection leaves the target out while it has no mapping, as
    /// the nix half's `omittedWhenEmpty` says.
    omitted_when_empty: bool,
    /// username, url, notes, tags.
    channels: [Channel; 4],
}

/// What [`Target::mapping_refuses`] is: from the target's settings, a mapping
/// and the roots safix stores under, why the target would not take it.
type MappingRefuses = fn(&Map<String, Value>, &Value, &[&str]) -> Option<String>;

/// Whether a projected placement is only an input to other generators, which no
/// store is ever offered.
fn is_intermediary(placement: &Value) -> bool {
    placement.get("intermediary") == Some(&Value::Bool(true))
}

/// One string of a projected record, or nothing where it holds none.
fn text<'v>(record: &'v Value, field: &str) -> &'v str {
    record.get(field).and_then(Value::as_str).unwrap_or("")
}

/// One string of a projected record, told apart from one it leaves out.
fn given<'v>(record: &'v Value, field: &str) -> Option<&'v str> {
    record.get(field).and_then(Value::as_str)
}

/// What a target that adds no rule or setting of its own leaves out.
const PLAIN: Target = Target {
    table: "",
    option: "",
    word: "",
    side: "",
    settings: &[],
    address: &[],
    names: |_, _| String::new(),
    companion: None,
    refuses: |_| None,
    refused_modes: &[],
    mapping_refuses: |_, _, _| None,
    overlaps: |_, _| false,
    settings_refuse: |_, _| Vec::new(),
    omitted_when_empty: false,
    channels: [Channel::Unsupported; 4],
};

/// The targets with a projected attribute of their own.
static FIRST: [Target; 4] = [
    Target {
        table: "keepassxc",
        option: "flake.safix.keepassxc",
        word: "keepassxc",
        side: "kdbx",
        settings: &[
            field("database", Holds::Optional),
            field("group", Holds::Default("safix")),
            Field {
                name: "key_file",
                projected: "keyFile",
                holds: Holds::Optional,
            },
            field(
                "yubikey",
                Holds::Table(&[
                    field("slot", Holds::Required),
                    field("serial", Holds::Optional),
                ]),
            ),
        ],
        address: &[field("path", Holds::Required)],
        names: |settings, side| {
            let group = settings.get("group").and_then(Value::as_str).unwrap_or("");
            format!("{group}/{}", text(side, "path"))
        },
        companion: Some("path"),
        channels: [
            Channel::Argv,
            Channel::Argv,
            Channel::Argv,
            Channel::Unsupported,
        ],
        ..PLAIN
    },
    Target {
        table: "pass",
        option: "flake.safix.pass",
        word: "pass",
        side: "pass",
        settings: &[field("store", Holds::Default("~/.password-store"))],
        address: &[field("path", Holds::Required)],
        names: |_, side| text(side, "path").to_owned(),
        companion: Some("path"),
        channels: [Channel::Stdin; 4],
        ..PLAIN
    },
    Target {
        table: "bitwarden",
        option: "flake.safix.bitwarden",
        word: "bitwarden",
        side: "bitwarden",
        settings: &[field("server", Holds::Optional)],
        address: &[
            field("folder", Holds::Optional),
            field("item", Holds::Required),
        ],
        names: |_, side| match side.get("folder").and_then(Value::as_str) {
            Some(folder) => format!("{folder}/{}", text(side, "item")),
            None => text(side, "item").to_owned(),
        },
        channels: [
            Channel::Stdin,
            Channel::Stdin,
            Channel::Stdin,
            Channel::Unsupported,
        ],
        ..PLAIN
    },
    Target {
        table: "onepassword",
        option: "flake.safix.onepassword",
        word: "1password",
        side: "onepassword",
        settings: &[field("account", Holds::Optional)],
        address: &[
            field("vault", Holds::Required),
            field("item", Holds::Required),
            Field {
                name: "replaces_passkey",
                projected: "replacesPasskey",
                holds: Holds::Flag,
            },
        ],
        names: |_, side| format!("{}/{}", text(side, "vault"), text(side, "item")),
        channels: [Channel::Stdin; 4],
        ..PLAIN
    },
];

/// A target registered in [`StoreTarget`], as a declaration file declares it.
/// `safix-declaration-file-agreement` holds each to its nix module.
///
/// Its table and its far side are its word. A target added there does not
/// compile until it is described here, which is what makes it declarable in a
/// `safix.toml`, mirrors included.
fn registered(target: StoreTarget) -> &'static Target {
    match target {
        StoreTarget::SecretService => &SECRET_SERVICE,
        StoreTarget::LastPass => &LASTPASS,
        StoreTarget::ProtonPass => &PROTONPASS,
        StoreTarget::Dashlane => &DASHLANE,
        StoreTarget::Bws => &BWS,
        StoreTarget::Passbolt => &PASSBOLT,
        StoreTarget::Keeper => &KEEPER,
        StoreTarget::SopsFile => &SOPS_FILE,
        StoreTarget::AgeDotenv => &AGE_DOTENV,
        StoreTarget::Gopass => &GOPASS,
        StoreTarget::Passage => &PASSAGE,
        StoreTarget::Ejson => &EJSON,
        StoreTarget::Kubernetes => &KUBERNETES,
        StoreTarget::MacosKeychain => &MACOS_KEYCHAIN,
        StoreTarget::Setec => &SETEC,
        StoreTarget::OpenBao => &OPENBAO,
        StoreTarget::HashicorpVault => &HASHICORP_VAULT,
        StoreTarget::AwsSecretsManager => &AWS_SECRETS_MANAGER,
        StoreTarget::AwsParameterStore => &AWS_PARAMETER_STORE,
        StoreTarget::GoogleSecretManager => &GOOGLE_SECRET_MANAGER,
        StoreTarget::AzureKeyVault => &AZURE_KEY_VAULT,
        StoreTarget::ScalewaySecretManager => &SCALEWAY_SECRET_MANAGER,
        StoreTarget::Doppler => &DOPPLER,
        StoreTarget::Infisical => &INFISICAL,
        StoreTarget::Fly => &FLY,
        StoreTarget::Cloudflare => &CLOUDFLARE,
        StoreTarget::CloudflareWorker => &CLOUDFLARE_WORKER,
        StoreTarget::Vercel => &VERCEL,
        StoreTarget::Gitlab => &GITLAB,
        StoreTarget::Heroku => &HEROKU,
    }
}

static SECRET_SERVICE: Target = Target {
    table: StoreTarget::SecretService.word(),
    option: "flake.safix.secretService",
    word: StoreTarget::SecretService.word(),
    side: StoreTarget::SecretService.word(),
    address: &[
        field("attributes", Holds::Names),
        field("label", Holds::Optional),
    ],
    names: |_, side| {
        side.get("attributes")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, value)| format!("{name}={}", value.as_str().unwrap_or("")))
            .collect::<Vec<_>>()
            .join(" ")
    },
    refuses: |side| {
        let attributes = side.get("attributes").and_then(Value::as_object)?;
        if attributes.is_empty() {
            return Some("is no attribute at all, so it names every item".to_owned());
        }
        attributes.contains_key(STATE_ATTRIBUTE).then(|| {
            format!(
                "holds '{STATE_ATTRIBUTE}', the attribute safix reserves for the item a two-way mapping records its last agreement in"
            )
        })
    },
    channels: [Channel::Unsupported; 4],
    ..PLAIN
};

/// The channels a target's own table names, in [`FIELD_NAMES`]'s order.
const fn channels(carries: &Capabilities) -> [Channel; 4] {
    [carries.username, carries.url, carries.notes, carries.tags]
}

/// Whether a string is a UUID, hexadecimal in either case.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

static LASTPASS: Target = Target {
    table: "lastpass",
    option: "flake.safix.lastpass",
    word: "lastpass",
    side: "lastpass",
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    companion: Some("name"),
    refuses: |side| {
        let name = text(side, "name");
        if name.is_empty() {
            Some("is empty, so it names no account".to_owned())
        } else if name.ends_with('/') {
            Some("ends with '/', so it names a folder".to_owned())
        } else if name.bytes().all(|byte| byte.is_ascii_digit()) {
            Some("is all digits, so lpass reads it as an account id rather than a name".to_owned())
        } else {
            None
        }
    },
    channels: channels(&crate::lastpass::CAPABILITIES),
    ..PLAIN
};

static PROTONPASS: Target = Target {
    table: "protonpass",
    option: "flake.safix.protonpass",
    word: "protonpass",
    side: "protonpass",
    address: &[
        field("vault", Holds::Required),
        field("title", Holds::Required),
    ],
    names: |_, side| format!("{}/{}", text(side, "vault"), text(side, "title")),
    refuses: |side| {
        let vault = text(side, "vault");
        if vault.is_empty() || text(side, "title").is_empty() {
            Some("leaves the vault or the title empty".to_owned())
        } else if vault.contains('/') {
            Some(
                "names a vault containing '/', which the address cannot tell apart from the title"
                    .to_owned(),
            )
        } else {
            None
        }
    },
    refused_modes: &[("two-way", crate::protonpass::NO_TWO_WAY)],
    channels: channels(&crate::protonpass::CAPABILITIES),
    ..PLAIN
};

static DASHLANE: Target = Target {
    table: "dashlane",
    option: "flake.safix.dashlane",
    word: "dashlane",
    side: "dashlane",
    address: &[field("title", Holds::Required)],
    names: |_, side| text(side, "title").to_owned(),
    refuses: |side| {
        text(side, "title")
            .is_empty()
            .then(|| "is empty, so it names no credential".to_owned())
    },
    refused_modes: &[
        ("safix-to-dashlane", crate::dashlane::READ_ONLY),
        ("two-way", crate::dashlane::READ_ONLY),
        ("backup", crate::dashlane::READ_ONLY),
    ],
    channels: channels(&crate::dashlane::CAPABILITIES),
    ..PLAIN
};

static BWS: Target = Target {
    table: "bws",
    option: "flake.safix.bws",
    word: "bws",
    side: "bws",
    address: &[
        field("project", Holds::Required),
        field("key", Holds::Required),
    ],
    names: |_, side| format!("{}/{}", text(side, "project"), text(side, "key")),
    refuses: |side| {
        if !is_uuid(text(side, "project")) {
            Some("does not name its project by UUID".to_owned())
        } else if text(side, "key").is_empty() {
            Some("leaves the key empty".to_owned())
        } else {
            None
        }
    },
    refused_modes: &[
        ("safix-to-bws", crate::bws::READ_ONLY),
        ("two-way", crate::bws::READ_ONLY),
        ("backup", crate::bws::READ_ONLY),
    ],
    channels: channels(&crate::bws::CAPABILITIES),
    ..PLAIN
};

static PASSBOLT: Target = Target {
    table: "passbolt",
    option: "flake.safix.passbolt",
    word: "passbolt",
    side: "passbolt",
    address: &[field("id", Holds::Required)],
    names: |_, side| text(side, "id").to_owned(),
    refuses: |side| {
        (!is_uuid(text(side, "id")))
            .then(|| "is not a UUID, the one thing the client reads a resource by".to_owned())
    },
    refused_modes: &[
        ("safix-to-passbolt", crate::passbolt::READ_ONLY),
        ("two-way", crate::passbolt::READ_ONLY),
        ("backup", crate::passbolt::READ_ONLY),
    ],
    channels: channels(&crate::passbolt::CAPABILITIES),
    ..PLAIN
};

static KEEPER: Target = Target {
    table: "keeper",
    option: "flake.safix.keeper",
    word: "keeper",
    side: "keeper",
    address: &[field("uid", Holds::Required)],
    names: |_, side| text(side, "uid").to_owned(),
    refuses: |side| {
        let uid = text(side, "uid");
        let shaped = uid.len() == 22
            && uid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        (!shaped).then(|| "is not a record UID: 22 letters, digits, '-' and '_'".to_owned())
    },
    refused_modes: &[
        ("safix-to-keeper", crate::keeper::READ_ONLY),
        ("two-way", crate::keeper::READ_ONLY),
        ("backup", crate::keeper::READ_ONLY),
    ],
    channels: channels(&crate::keeper::CAPABILITIES),
    ..PLAIN
};

/// The path a SOPS or EJSON far side names inside its file.
fn key_path(side: &Value) -> Vec<&str> {
    text(side, "key").split('/').collect()
}

/// The address of a value inside a file, `<file>#<key path>`.
fn in_file(_: &Map<String, Value>, side: &Value) -> String {
    format!("{}#{}", text(side, "file"), text(side, "key"))
}

const SOPS_STATE: &str = crate::sops_file::STATE_KEY;

static SOPS_FILE: Target = Target {
    table: "sops-file",
    option: "flake.safix.sopsFile",
    word: "sops-file",
    side: "sops-file",
    address: &[
        field("file", Holds::Required),
        field("key", Holds::Required),
        field("format", Holds::OneOf(&["yaml", "json", "dotenv", "ini"])),
    ],
    names: in_file,
    refuses: |side| {
        let path = key_path(side);
        let (first, last) = (path.first()?, path.last()?);
        let why = if *first == SOPS_STATE
            || last.starts_with(crate::sops_file::STATE_PREFIX)
            || last.ends_with(STATE_SUFFIX)
        {
            "is the key safix keeps a two-way mapping's last agreement under"
        } else if text(side, "file").is_empty() {
            "names no file"
        } else if text(side, "file").starts_with("/nix/store") {
            "is in the nix store, which nothing can write"
        } else if path.contains(&"") {
            "has an empty part in its key path"
        } else if *first == "sops" {
            "is the file's own SOPS metadata"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    mapping_refuses: |_, mapping, roots| {
        let file = mapping
            .pointer("/sops-file/file")
            .and_then(Value::as_str)
            .unwrap_or("");
        roots
            .iter()
            .any(|root| {
                file.strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .then(|| "is a file safix governs itself".to_owned())
    },
    ..PLAIN
};

static AGE_DOTENV: Target = Target {
    table: "age-dotenv",
    option: "flake.safix.ageDotenv",
    word: "age-dotenv",
    side: "age-dotenv",
    settings: &[field(
        "files",
        Holds::Named(&[
            field("path", Holds::Required),
            Field {
                name: "all_recipients_after_write",
                projected: "allRecipientsAfterWrite",
                holds: Holds::Strings,
            },
        ]),
    )],
    address: &[
        field("file", Holds::Required),
        field("key", Holds::Required),
    ],
    names: in_file,
    refuses: |side| {
        let key = text(side, "key");
        let sound = !key.starts_with(|first: char| first.is_ascii_digit())
            && !key.is_empty()
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        (!sound).then(|| "is not a name every dotenv reader accepts".to_owned())
    },
    mapping_refuses: |settings, mapping, _| {
        let name = mapping
            .pointer("/age-dotenv/file")
            .and_then(Value::as_str)
            .unwrap_or("");
        let Some(file) = settings.get("files").and_then(|files| files.get(name)) else {
            return Some("names a file flake.safix.ageDotenv.files does not declare".to_owned());
        };
        let unnamed = recipients_after_write(file).next().is_none();
        (text(mapping, "mode") != "age-dotenv-to-safix" && unnamed).then(|| {
            format!(
                "writes the file, and flake.safix.ageDotenv.files.{name}.allRecipientsAfterWrite does not say who it is encrypted to afterwards"
            )
        })
    },
    settings_refuse: |settings, _| {
        let mut paths: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut messages = Vec::new();
        for (name, file) in settings
            .get("files")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            paths.entry(text(file, "path")).or_default().push(name);
            let hybrid = recipients_after_write(file)
                .filter(|recipient| crate::ciphertext::is_hybrid_recipient(recipient))
                .count();
            if hybrid > 0 && hybrid < recipients_after_write(file).count() {
                messages.push(format!(
                    ".files.{name}.allRecipientsAfterWrite mixes post-quantum (age1pq1, age1tagpq1) and classic recipients, which age refuses to encrypt one file to"
                ));
            }
        }
        messages.extend(
            paths
                .into_iter()
                .filter(|(_, names)| names.len() > 1)
                .map(|(path, names)| format!(".files {} both name {path}", names.join(" and "))),
        );
        messages
    },
    ..PLAIN
};

/// The recipients one projected age-encrypted dotenv file has after a write.
fn recipients_after_write(file: &Value) -> impl Iterator<Item = &str> {
    file.get("allRecipientsAfterWrite")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Why a `gopass` or `passage` store holds no entry at a path.
fn no_entry(side: &Value, tool: &str) -> Option<String> {
    let path = text(side, "path");
    if path.is_empty() {
        Some("is no path at all".to_owned())
    } else if path.starts_with('-') {
        Some(format!("begins with '-', which {tool} reads as an option"))
    } else if path.starts_with('/') || path.ends_with('/') {
        Some("begins or ends with '/', so it names no entry".to_owned())
    } else if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        Some("has a part that names no folder of the store".to_owned())
    } else {
        None
    }
}

static GOPASS: Target = Target {
    table: "gopass",
    option: "flake.safix.gopass",
    word: "gopass",
    side: "gopass",
    address: &[field("path", Holds::Required)],
    names: |_, side| text(side, "path").to_owned(),
    companion: Some("path"),
    refuses: |side| no_entry(side, "gopass"),
    channels: [Channel::Stdin; 4],
    ..PLAIN
};

static PASSAGE: Target = Target {
    table: "passage",
    option: "flake.safix.passage",
    word: "passage",
    side: "passage",
    settings: &[field("store", Holds::Default("~/.passage/store"))],
    address: &[field("path", Holds::Required)],
    names: |_, side| text(side, "path").to_owned(),
    companion: Some("path"),
    refuses: |side| no_entry(side, "passage"),
    channels: [Channel::Stdin; 4],
    ..PLAIN
};

const EJSON_NO_WRITE: &str = "ejson encrypts only what a file already holds in the clear, so there is no way in that keeps the value off the disk";

static EJSON: Target = Target {
    table: "ejson",
    option: "flake.safix.ejson",
    word: "ejson",
    side: "ejson",
    settings: &[field("keydir", Holds::Optional)],
    address: &[
        field("file", Holds::Required),
        field("key", Holds::Required),
    ],
    names: in_file,
    refuses: |side| {
        let path = key_path(side);
        let why = if text(side, "file").is_empty() {
            "names no file"
        } else if path.contains(&"") {
            "has an empty part in its key path"
        } else if path.last().is_some_and(|last| last.starts_with('_')) {
            "is a key ejson leaves readable, because its name begins with '_'"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    refused_modes: &[
        ("safix-to-ejson", EJSON_NO_WRITE),
        ("two-way", EJSON_NO_WRITE),
        ("backup", EJSON_NO_WRITE),
    ],
    ..PLAIN
};

/// Whether Kubernetes accepts a name as a DNS subdomain.
fn is_subdomain(name: &str) -> bool {
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 253
        && name.split('.').all(|label| {
            let label = label.as_bytes();
            label.first().is_some_and(edge)
                && label.last().is_some_and(edge)
                && label.iter().all(|byte| edge(byte) || *byte == b'-')
        })
}

static KUBERNETES: Target = Target {
    table: "kubernetes",
    option: "flake.safix.kubernetes",
    word: "kubernetes",
    side: "kubernetes",
    settings: &[field("context", Holds::Optional)],
    address: &[
        field("namespace", Holds::Required),
        field("secret", Holds::Required),
        field("key", Holds::Required),
    ],
    names: |_, side| {
        format!(
            "{}/{}#{}",
            text(side, "namespace"),
            text(side, "secret"),
            text(side, "key")
        )
    },
    companion: Some("secret"),
    refuses: |side| {
        let key = text(side, "key");
        let held = !key.is_empty()
            && key != "."
            && !key.starts_with("..")
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
        let why = if !is_subdomain(text(side, "namespace")) {
            "is in a namespace Kubernetes could not have"
        } else if !is_subdomain(text(side, "secret")) {
            "is a Secret name Kubernetes does not accept"
        } else if !held {
            "is a key a Secret cannot hold"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    settings_refuse: |settings, mapped| {
        let unset = settings.get("context").is_none_or(Value::is_null);
        (mapped && unset)
            .then(|| {
                ".context is not set, and safix never writes to whichever context happens to be current"
                    .to_owned()
            })
            .into_iter()
            .collect()
    },
    ..PLAIN
};

static MACOS_KEYCHAIN: Target = Target {
    table: "macos-keychain",
    option: "flake.safix.macosKeychain",
    word: "macos-keychain",
    side: "macos-keychain",
    settings: &[field(
        "keychain",
        Holds::Default("~/Library/Keychains/login.keychain-db"),
    )],
    address: &[
        field("service", Holds::Required),
        field("account", Holds::Required),
        field("label", Holds::Optional),
    ],
    names: |_, side| {
        format!(
            "service={} account={}",
            text(side, "service"),
            text(side, "account")
        )
    },
    companion: Some("service"),
    refuses: |side| {
        let named: Vec<&str> = ["service", "account", "label"]
            .into_iter()
            .filter_map(|name| side.get(name).and_then(Value::as_str))
            .collect();
        if named.contains(&"") {
            Some("has an empty name in it".to_owned())
        } else if named.iter().any(|name| name.contains('\n')) {
            Some("holds a line break, which ends the command security reads".to_owned())
        } else {
            None
        }
    },
    ..PLAIN
};

static SETEC: Target = Target {
    table: "setec",
    option: "flake.safix.setec",
    word: "setec",
    side: "setec",
    settings: &[field("server", Holds::Optional)],
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    companion: Some("name"),
    refuses: |side| {
        let name = text(side, "name");
        if name.is_empty() {
            Some("is no name at all".to_owned())
        } else if name.starts_with('-') {
            Some("begins with '-', which setec reads as a flag".to_owned())
        } else {
            None
        }
    },
    settings_refuse: |settings, mapped| {
        let private = settings
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(|server| server.starts_with("https://"));
        (mapped && !private)
            .then(|| {
                ".server is not an https:// URL, and a value would cross to it in the clear or not at all"
                    .to_owned()
            })
            .into_iter()
            .collect()
    },
    ..PLAIN
};

/// What the two KV version 2 servers share: a path inside a mount, and a key
/// in the secret there.
const KV: Target = Target {
    settings: &[
        field("address", Holds::Optional),
        field("namespace", Holds::Optional),
        field("mount", Holds::Default("secret")),
        field("prefix", Holds::Optional),
    ],
    address: &[
        field("name", Holds::Required),
        field(
            "key",
            Holds::Default(crate::secret_store::vault::DEFAULT_KEY),
        ),
    ],
    names: |_, side| crate::secret_store::vault::address(text(side, "name"), text(side, "key")),
    companion: Some("name"),
    refuses: |side| {
        let (name, key) = (text(side, "name"), text(side, "key"));
        let why = if name.is_empty() {
            "has an empty path"
        } else if name.starts_with('/') || name.ends_with('/') {
            "begins or ends with '/', so it names a folder rather than a secret"
        } else if name.contains("//") {
            "holds an empty path segment, which the server folds into another path"
        } else if name.starts_with('-') {
            "begins with '-', which the client reads as an option"
        } else if name.contains('#') {
            "holds '#' in its path, which an address uses to separate the key"
        } else if key.is_empty() {
            "has an empty key"
        } else if key.contains('#') {
            "has '#' in its key, which an address uses to separate the path from the key"
        } else if key.contains('=') {
            "has '=' in its key, which the client reads as the end of the key"
        } else if key.starts_with('-') {
            "has a key beginning with '-', which the client reads as an option"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    ..PLAIN
};

static OPENBAO: Target = Target {
    table: "openbao",
    option: "flake.safix.openbao",
    word: "openbao",
    side: "openbao",
    ..KV
};

static HASHICORP_VAULT: Target = Target {
    table: "hashicorp-vault",
    option: "flake.safix.hashicorpVault",
    word: "hashicorp-vault",
    side: "hashicorp-vault",
    ..KV
};

/// What the two AWS stores share: a name in one account and region.
const AWS: Target = Target {
    settings: &[
        field("region", Holds::Optional),
        field("profile", Holds::Optional),
        field("endpoint", Holds::Optional),
        field("prefix", Holds::Optional),
    ],
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    companion: Some("name"),
    ..PLAIN
};

/// Whether a name is made of ASCII letters, digits and `others` alone, and is
/// neither empty nor longer than `most`.
fn admitted(name: &str, others: &str, most: usize) -> bool {
    (1..=most).contains(&name.len())
        && name
            .chars()
            .all(|held| held.is_ascii_alphanumeric() || others.contains(held))
}

static AWS_SECRETS_MANAGER: Target = Target {
    table: "aws-secrets-manager",
    option: "flake.safix.awsSecretsManager",
    word: "aws-secrets-manager",
    side: "aws-secrets-manager",
    refuses: |side| {
        let name = text(side, "name");
        let suffixed = name.rsplit_once('-').is_some_and(|(_, last)| {
            last.len() == 6 && last.bytes().all(|byte| byte.is_ascii_alphanumeric())
        });
        let why = if !admitted(name, "/_+=.@-", 512) {
            "is not 1 to 512 of the characters Secrets Manager admits (letters, digits and /_+=.@-)"
        } else if name.starts_with('-') {
            "begins with '-', which the CLI reads as an option"
        } else if suffixed {
            "ends in a hyphen and six characters, which Secrets Manager reads as the random suffix of a full ARN and may resolve to another secret"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    ..AWS
};

static AWS_PARAMETER_STORE: Target = Target {
    table: "aws-parameter-store",
    option: "flake.safix.awsParameterStore",
    word: "aws-parameter-store",
    side: "aws-parameter-store",
    refuses: |side| {
        let name = text(side, "name");
        let lowered = name.to_ascii_lowercase();
        let first = lowered.strip_prefix('/').unwrap_or(&lowered);
        let why = if !admitted(name, "/_.-", 1011) {
            "is not 1 to 1011 of the characters Parameter Store admits (letters, digits and /_.-)"
        } else if name.starts_with('-') {
            "begins with '-', which the CLI reads as an option"
        } else if name.contains('/') && !name.starts_with('/') {
            "holds '/' without beginning with one, which Parameter Store refuses for a hierarchical name"
        } else if first.starts_with("aws") || first.starts_with("ssm") {
            "begins with 'aws' or 'ssm', which Parameter Store reserves"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    ..AWS
};

/// Why a cloud store's own companion name, in any case, is not a mapping's.
const COMPANION: &str =
    "ends in '-safix-sync-state', which is where safix keeps a two-way mapping's last agreement";

/// Whether a name is a companion's on a store whose names may ignore case.
fn is_companion(name: &str) -> bool {
    name.to_ascii_lowercase()
        .ends_with(crate::secret_store::CLOUD_STATE_SUFFIX)
}

/// One message per setting in `needed` that is unset once a mapping is
/// declared.
fn unset(settings: &Map<String, Value>, mapped: bool, needed: &[(&str, &str)]) -> Vec<String> {
    needed
        .iter()
        .filter(|(name, _)| mapped && settings.get(*name).is_none_or(Value::is_null))
        .map(|(name, why)| format!(".{name} is null while mappings are declared, and {why}"))
        .collect()
}

static GOOGLE_SECRET_MANAGER: Target = Target {
    table: "google-secret-manager",
    option: "flake.safix.googleSecretManager",
    word: "google-secret-manager",
    side: "google-secret-manager",
    settings: &[
        field("project", Holds::Optional),
        field("location", Holds::Optional),
        field("account", Holds::Optional),
        field("prefix", Holds::Optional),
    ],
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    refuses: |side| {
        let name = text(side, "name");
        let why = if is_companion(name) {
            COMPANION
        } else if !admitted(name, "_-", 238) || name.starts_with('-') {
            "is not a letter, digit or underscore followed by up to 237 letters, digits, underscores and hyphens, the names Secret Manager admits with room for the '-safix-sync-state' companion"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    settings_refuse: |settings, mapped| {
        unset(
            settings,
            mapped,
            &[(
                "project",
                "the same name is another secret in every project",
            )],
        )
    },
    ..PLAIN
};

static AZURE_KEY_VAULT: Target = Target {
    table: "azure-key-vault",
    option: "flake.safix.azureKeyVault",
    word: "azure-key-vault",
    side: "azure-key-vault",
    settings: &[
        field("vault", Holds::Optional),
        field("subscription", Holds::Optional),
        field("prefix", Holds::Optional),
    ],
    address: &[field("name", Holds::Required)],
    // Lower-cased, so two names Key Vault reads as one are two mappings onto
    // one address.
    names: |_, side| text(side, "name").to_ascii_lowercase(),
    refuses: |side| {
        let name = text(side, "name");
        let why = if is_companion(name) {
            COMPANION
        } else if !admitted(name, "-", 110) || name.starts_with('-') {
            "is not a letter or digit followed by up to 109 letters, digits and hyphens, the names Key Vault admits with room for the '-safix-sync-state' companion"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    settings_refuse: |settings, mapped| {
        unset(
            settings,
            mapped,
            &[("vault", "the same name is another secret in every vault")],
        )
    },
    ..PLAIN
};

static SCALEWAY_SECRET_MANAGER: Target = Target {
    table: "scaleway-secret-manager",
    option: "flake.safix.scalewaySecretManager",
    word: "scaleway-secret-manager",
    side: "scaleway-secret-manager",
    settings: &[
        field("project", Holds::Optional),
        field("region", Holds::Optional),
        field("profile", Holds::Optional),
        field("prefix", Holds::Optional),
    ],
    address: &[
        field("name", Holds::Required),
        field(
            "path",
            Holds::Default(crate::secret_store::scaleway::DEFAULT_PATH),
        ),
    ],
    names: |_, side| crate::secret_store::scaleway::address(text(side, "path"), text(side, "name")),
    refuses: |side| {
        let (name, path) = (text(side, "name"), text(side, "path"));
        let sound = path == "/"
            || path.strip_prefix('/').is_some_and(|rest| {
                rest.split('/')
                    .all(|part| admitted(part, "._-", part.len()))
            });
        if !sound {
            Some(format!(
                "has the path '{path}', which is not '/' or segments of letters, digits, dots, underscores and hyphens that each follow a '/'"
            ))
        } else if is_companion(name) {
            Some(COMPANION.to_owned())
        } else if !admitted(name, "._-", 238) {
            Some("is not 1 to 238 letters, digits, dots, underscores and hyphens after its path, the names Secret Manager admits with room for the '-safix-sync-state' companion".to_owned())
        } else {
            None
        }
    },
    settings_refuse: |settings, mapped| {
        unset(
            settings,
            mapped,
            &[
                (
                    "project",
                    "the same path and name are another secret in every project",
                ),
                (
                    "region",
                    "the same path and name are another secret in every region",
                ),
            ],
        )
    },
    ..PLAIN
};

/// A setting that says where a store is: its name, whether a value has its
/// form, and that form as a refusal names it.
type Place<'a> = (&'a str, fn(&str) -> bool, &'a str);

/// One message per setting in `needed` that is unset, or has not its form, once
/// a mapping is declared.
fn unreachable_place(
    settings: &Map<String, Value>,
    mapped: bool,
    title: &str,
    needed: &[Place<'_>],
) -> Vec<String> {
    if !mapped {
        return Vec::new();
    }
    needed
        .iter()
        .filter_map(
            |(name, sound, wanted)| match settings.get(*name).and_then(Value::as_str) {
                None => Some(format!(
                    ".{name} is not set, and safix reaches {title} only where the declaration says"
                )),
                Some(value) if !sound(value) => Some(format!(
                    ".{name} is '{value}', which does not match {wanted}"
                )),
                Some(_) => None,
            },
        )
        .collect()
}

/// Letters, digits, underscores and `others`, beginning with none of `others`.
fn is_slug(value: &str, others: &str) -> bool {
    value.chars().enumerate().all(|(at, held)| {
        held.is_ascii_alphanumeric() || held == '_' || (at > 0 && others.contains(held))
    }) && !value.is_empty()
}

static DOPPLER: Target = Target {
    table: "doppler",
    option: "flake.safix.doppler",
    word: "doppler",
    side: "doppler",
    settings: &[
        field("project", Holds::Optional),
        field("config", Holds::Optional),
        field("prefix", Holds::Optional),
    ],
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    refuses: |side| {
        let name = text(side, "name");
        let upper = name.to_ascii_uppercase();
        let provided = [
            "DOPPLER_PROJECT",
            "DOPPLER_ENVIRONMENT",
            "DOPPLER_CONFIG",
            "DOPPLER_CLI",
        ];
        let why = if name.ends_with(crate::secret_store::doppler::STATE_SUFFIX) {
            "ends in '_SAFIX_SYNC_STATE', which is where safix keeps a two-way mapping's last agreement"
        } else if !admitted(name, "_/:.-", usize::MAX) || name.starts_with('-') {
            "is not made of the characters Doppler admits (letters, digits and _/:.-) or begins with '-'"
        } else if name.len() > 183 {
            "is longer than 183 characters, which leaves no room for '_SAFIX_SYNC_STATE' in the 200 Doppler admits"
        } else if provided.contains(&upper.as_str()) || upper.starts_with("DOPPLER_CLI_") {
            "is a name Doppler reserves"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    settings_refuse: |settings, mapped| {
        let slug = |value: &str| is_slug(value, ".-");
        let wanted = "[A-Za-z0-9_][A-Za-z0-9_.-]*";
        unreachable_place(
            settings,
            mapped,
            "Doppler",
            &[("config", slug, wanted), ("project", slug, wanted)],
        )
    },
    ..PLAIN
};

static INFISICAL: Target = Target {
    table: "infisical",
    option: "flake.safix.infisical",
    word: "infisical",
    side: "infisical",
    settings: &[
        field("address", Holds::Default("https://app.infisical.com")),
        field("project", Holds::Optional),
        field("environment", Holds::Optional),
        field("path", Holds::Default("/")),
        field("prefix", Holds::Optional),
    ],
    address: &[field("name", Holds::Required)],
    names: |_, side| text(side, "name").to_owned(),
    refuses: |side| {
        let name = text(side, "name");
        let why = if name.ends_with(crate::secret_store::infisical::STATE_SUFFIX) {
            "ends in '_SAFIX_SYNC_STATE', which is where safix keeps a two-way mapping's last agreement"
        } else if !admitted(name, "_.-", usize::MAX)
            || name.starts_with(|first: char| !first.is_ascii_alphabetic() && first != '_')
        {
            "is not made of letters, digits and _.-, beginning with a letter or '_'"
        } else if name.len() > 483 {
            "is longer than 483 characters, which leaves no room for '_SAFIX_SYNC_STATE' in the 500 Infisical admits"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    settings_refuse: |settings, mapped| {
        let slug = |value: &str| is_slug(value, "-");
        let wanted = "[A-Za-z0-9_][A-Za-z0-9_-]*";
        unreachable_place(
            settings,
            mapped,
            "Infisical",
            &[
                (
                    "address",
                    |value| {
                        value
                            .strip_prefix("https://")
                            .or_else(|| value.strip_prefix("http://"))
                            .is_some_and(|rest| {
                                !rest.is_empty() && !rest.contains(char::is_whitespace)
                            })
                    },
                    "https?://[^[:space:]]+",
                ),
                ("environment", slug, wanted),
                (
                    "path",
                    |value| {
                        value == "/"
                            || value.strip_prefix('/').is_some_and(|rest| {
                                rest.split('/').all(|part| admitted(part, "_-", part.len()))
                            })
                    },
                    "/|(/[A-Za-z0-9_-]+)+",
                ),
                ("project", slug, wanted),
            ],
        )
    },
    ..PLAIN
};

static FLY: Target = Target {
    table: "fly",
    option: "flake.safix.fly",
    word: "fly",
    side: "fly",
    address: &[
        field("app", Holds::Required),
        field("name", Holds::Required),
    ],
    names: |_, side| format!("{}/{}", text(side, "app"), text(side, "name")),
    refuses: |side| {
        let app = text(side, "app");
        let sound = !app.is_empty()
            && !app.starts_with('-')
            && app
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !sound {
            Some("names an app that is not lowercase letters, digits and hyphens".to_owned())
        } else if !admitted(text(side, "name"), "_", usize::MAX) {
            Some("names a secret that is not letters, digits and underscores, the only ones Fly admits".to_owned())
        } else {
            None
        }
    },
    refused_modes: &[
        (
            "safix-to-fly",
            "Fly never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the app does not have and replaces none",
        ),
        (
            "fly-to-safix",
            "Fly never returns a stored value, so there is nothing to pull; declare backup, which creates a name the app does not have",
        ),
        (
            "two-way",
            "Fly never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the app does not have and replaces none",
        ),
    ],
    ..PLAIN
};

/// Whether an id is 32 lowercase hexadecimal digits, as Cloudflare's are.
fn is_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

static CLOUDFLARE: Target = Target {
    table: "cloudflare",
    option: "flake.safix.cloudflare",
    word: "cloudflare",
    side: "cloudflare",
    address: &[
        field("account", Holds::Required),
        field("store", Holds::Required),
        field("name", Holds::Required),
        field(
            "scopes",
            Holds::SomeOf {
                of: &[
                    "workers",
                    "ai_gateway",
                    "dex",
                    "access",
                    "containers",
                    "websearch",
                    "agents",
                ],
                unset: &["workers"],
            },
        ),
    ],
    names: |_, side| {
        format!(
            "{}/{}/{}",
            text(side, "account"),
            text(side, "store"),
            text(side, "name")
        )
    },
    refuses: |side| {
        let why = if !is_id(text(side, "account")) {
            "names an account that is not an id of 32 lowercase hexadecimal digits"
        } else if !is_id(text(side, "store")) {
            "names a store that is not an id of 32 lowercase hexadecimal digits"
        } else if !admitted(text(side, "name"), "_-", usize::MAX) {
            "names a secret that is not letters, digits, hyphens and underscores"
        } else {
            return None;
        };
        Some(why.to_owned())
    },
    refused_modes: &[
        (
            "safix-to-cloudflare",
            "Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the store does not have and replaces none",
        ),
        (
            "cloudflare-to-safix",
            "Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which creates a name the store does not have",
        ),
        (
            "two-way",
            "Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the store does not have and replaces none",
        ),
    ],
    ..PLAIN
};

static CLOUDFLARE_WORKER: Target = Target {
    table: "cloudflare-worker",
    option: "flake.safix.cloudflareWorker",
    word: "cloudflare-worker",
    omitted_when_empty: true,
    side: "cloudflare-worker",
    address: &[
        field("account", Holds::Required),
        field("worker", Holds::Required),
        field("name", Holds::Required),
    ],
    names: |_, side| {
        format!(
            "{}/{}/{}",
            text(side, "account"),
            text(side, "worker"),
            text(side, "name")
        )
    },
    refuses: |side| {
        crate::secret_store::cloudflare_worker::refused(
            text(side, "account"),
            text(side, "worker"),
            text(side, "name"),
        )
        .map(str::to_owned)
    },
    refused_modes: &[
        (
            "safix-to-cloudflare-worker",
            "Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which stages a secret the Worker does not have and replaces none",
        ),
        (
            "cloudflare-worker-to-safix",
            "Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which stages a secret the Worker does not have",
        ),
        (
            "two-way",
            "Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which stages a secret the Worker does not have and replaces none",
        ),
    ],
    ..PLAIN
};

/// The environments a Vercel mapping's far side names.
fn vercel_targets(side: &Value) -> Vec<&str> {
    side.get("targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

static VERCEL: Target = Target {
    table: "vercel",
    option: "flake.safix.vercel",
    word: "vercel",
    omitted_when_empty: true,
    side: "vercel",
    address: &[
        field("team", Holds::Optional),
        field("project", Holds::Required),
        field("name", Holds::Required),
        field(
            "targets",
            Holds::SomeOf {
                of: &vercel::ENVIRONMENTS,
                unset: &[],
            },
        ),
        field("branch", Holds::Optional),
    ],
    names: |_, side| {
        let given = |field: &str| side.get(field).and_then(Value::as_str);
        format!(
            "{}{}/{}@{}{}",
            given("team").map_or_else(String::new, |team| format!("{team}/")),
            text(side, "project"),
            text(side, "name"),
            vercel::environments(vercel_targets(side).into_iter()),
            given("branch").map_or_else(String::new, |branch| format!(":{branch}")),
        )
    },
    refuses: |side| {
        let given = |field: &str| side.get(field).and_then(Value::as_str);
        vercel::refused(
            given("team"),
            text(side, "project"),
            text(side, "name"),
            &vercel_targets(side),
            given("branch"),
        )
        .map(str::to_owned)
    },
    overlaps: |one, other| {
        ["team", "project", "name", "branch"]
            .iter()
            .all(|field| one.get(field) == other.get(field))
            && vercel_targets(one)
                .iter()
                .any(|target| vercel_targets(other).contains(target))
    },
    refused_modes: &[
        (
            "safix-to-vercel",
            "Vercel never returns a sensitive value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a variable the project does not have and replaces none",
        ),
        (
            "vercel-to-safix",
            "Vercel never returns a sensitive value, so there is nothing to pull; declare backup, which creates a variable the project does not have",
        ),
        (
            "two-way",
            "Vercel never returns a sensitive value, so safix cannot tell which side changed; declare backup, which creates a variable the project does not have and replaces none",
        ),
    ],
    ..PLAIN
};

static GITLAB: Target = Target {
    table: "gitlab",
    option: "flake.safix.gitlab",
    word: "gitlab",
    omitted_when_empty: true,
    side: "gitlab",
    settings: &[
        field("address", Holds::Default(gitlab::DEFAULT_ADDRESS)),
        field("prefix", Holds::Optional),
    ],
    address: &[
        field("project", Holds::Optional),
        field("group", Holds::Optional),
        field("key", Holds::Required),
        field("environment", Holds::Default(gitlab::EVERY_ENVIRONMENT)),
        field("protected", Holds::Flag),
        field("masked", Holds::Flag),
        field("hidden", Holds::Flag),
    ],
    names: |_, side| {
        gitlab::address(
            &gitlab::holder(given(side, "project"), given(side, "group")),
            text(side, "key"),
            text(side, "environment"),
        )
    },
    refuses: |side| {
        gitlab::problem(
            given(side, "project"),
            given(side, "group"),
            text(side, "key"),
            text(side, "environment"),
        )
        .map(str::to_owned)
    },
    refused_modes: &[
        ("safix-to-gitlab", gitlab::NO_PUSH),
        ("two-way", gitlab::NO_TWO_WAY),
    ],
    mapping_refuses: |_, mapping, _| {
        let hidden = mapping.pointer("/gitlab/hidden") == Some(&Value::Bool(true));
        (hidden && text(mapping, "mode") == "gitlab-to-safix")
            .then(|| gitlab::HIDDEN_PULL.to_owned())
    },
    settings_refuse: |settings, mapped| {
        settings
            .get("address")
            .and_then(Value::as_str)
            .filter(|address| mapped && !gitlab::is_instance(address))
            .map(|address| {
                format!(
                    ".address is '{address}', which is not https:// and a host, with no '/' at its end"
                )
            })
            .into_iter()
            .collect()
    },
    ..PLAIN
};

static HEROKU: Target = Target {
    table: "heroku",
    option: "flake.safix.heroku",
    word: "heroku",
    omitted_when_empty: true,
    side: "heroku",
    address: &[
        field("app", Holds::Required),
        field("name", Holds::Required),
    ],
    names: |_, side| format!("{}/{}", text(side, "app"), text(side, "name")),
    refuses: |side| {
        crate::secret_store::heroku::problem(text(side, "app"), text(side, "name"))
            .map(str::to_owned)
    },
    ..PLAIN
};

/// Every target a declaration file may name.
fn targets() -> impl Iterator<Item = &'static Target> {
    FIRST
        .iter()
        .chain(StoreTarget::ALL.iter().map(|target| registered(*target)))
}

const FIELD_NAMES: [&str; 4] = ["username", "url", "notes", "tags"];

/// One later file's sync tables over an earlier one's: a scalar of a target's
/// table and a mapping are replaced by name, and a mirror is replaced whole.
pub(crate) fn overlay(base: &mut BTreeMap<String, Value>, own: BTreeMap<String, Value>) {
    for (table, value) in own {
        let Value::Object(own) = value else {
            base.insert(table, value);
            continue;
        };
        let merged = base
            .entry(table.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(merged) = merged else {
            continue;
        };
        for (key, value) in own {
            match (key.as_str(), merged.get_mut(&key), value) {
                ("mappings", Some(Value::Object(held)), Value::Object(added))
                    if table != MIRRORS =>
                {
                    held.extend(added);
                }
                (_, _, value) => {
                    merged.insert(key, value);
                }
            }
        }
    }
}

/// Reads one target's or the mirrors' tables against the placements the
/// declarations resolve to.
struct Reader<'a> {
    file: &'a str,
    placements: &'a Map<String, Value>,
    declarations: &'a Declarations,
}

impl Reader<'_> {
    fn invalid(&self, table: &str, rule: impl Into<String>) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: table.to_owned(),
            rule: rule.into(),
        }
    }

    fn object<'v>(&self, value: &'v Value, at: &str) -> Result<&'v Map<String, Value>> {
        value
            .as_object()
            .ok_or_else(|| self.invalid(at, "is not a table"))
    }

    fn known(&self, table: &Map<String, Value>, at: &str, known: &[&str]) -> Result<()> {
        match table.keys().find(|key| !known.contains(&key.as_str())) {
            Some(key) => Err(self.invalid(at, format!("`{key}` is not a field safix reads here"))),
            None => Ok(()),
        }
    }

    fn string(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<Option<String>> {
        match table.get(field) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(self.invalid(at, format!("`{field}` is not a string"))),
        }
    }

    fn required(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<String> {
        self.string(table, at, field)?
            .ok_or_else(|| self.invalid(at, format!("`{field}` is missing")))
    }

    fn strings(&self, table: &Map<String, Value>, at: &str, field: &str) -> Result<Vec<String>> {
        let not = || self.invalid(at, format!("`{field}` is not an array of strings"));
        match table.get(field) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned).ok_or_else(not))
                .collect(),
            Some(_) => Err(not()),
        }
    }

    /// A field's value: a string, or `{ entry = "<name>" }`.
    fn field_value(&self, value: &Value, at: &str, field: &str) -> Result<Value> {
        match value {
            Value::String(_) => Ok(value.clone()),
            Value::Object(table)
                if table.len() == 1 && table.get("entry").is_some_and(Value::is_string) =>
            {
                Ok(value.clone())
            }
            _ => Err(self.invalid(
                at,
                format!("`{field}` is neither a string nor {{ entry = \"<name>\" }}"),
            )),
        }
    }

    fn fields(&self, value: Option<&Value>, at: &str) -> Result<Value> {
        let empty = Map::new();
        let table = match value {
            None => &empty,
            Some(value) => self.object(value, at)?,
        };
        self.known(table, at, &FIELD_NAMES)?;
        let one = |field: &str| -> Result<Value> {
            table
                .get(field)
                .map_or(Ok(Value::Null), |value| self.field_value(value, at, field))
        };
        let tags = match table.get("tags") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| self.field_value(item, at, "tags"))
                .collect::<Result<_>>()?,
            Some(_) => return Err(self.invalid(at, "`tags` is not an array")),
        };
        Ok(json!({
            "username": one("username")?,
            "url": one("url")?,
            "notes": one("notes")?,
            "tags": tags,
        }))
    }

    /// The declared fields of one table, projected.
    fn record(
        &self,
        table: &Map<String, Value>,
        at: &str,
        fields: &[Field],
    ) -> Result<Map<String, Value>> {
        let mut record = Map::new();
        for field in fields {
            let value = match field.holds {
                Holds::Required => Value::String(self.required(table, at, field.name)?),
                Holds::Optional => self
                    .string(table, at, field.name)?
                    .map_or(Value::Null, Value::String),
                Holds::Default(default) => Value::String(
                    self.string(table, at, field.name)?
                        .unwrap_or_else(|| default.to_owned()),
                ),
                Holds::Flag => match table.get(field.name) {
                    None => Value::Bool(false),
                    Some(Value::Bool(flag)) => Value::Bool(*flag),
                    Some(_) => {
                        return Err(
                            self.invalid(at, format!("`{}` is not true or false", field.name))
                        );
                    }
                },
                Holds::Names => {
                    let at = format!("{at}.{}", field.name);
                    let names = self.object(
                        table
                            .get(field.name)
                            .ok_or_else(|| self.invalid(&at, "is missing"))?,
                        &at,
                    )?;
                    if let Some((name, _)) = names.iter().find(|(_, value)| !value.is_string()) {
                        return Err(self.invalid(&at, format!("`{name}` is not a string")));
                    }
                    Value::Object(names.clone())
                }
                Holds::OneOf(words) => match self.string(table, at, field.name)? {
                    None => Value::Null,
                    Some(word) if words.contains(&word.as_str()) => Value::String(word),
                    Some(_) => {
                        return Err(self.invalid(
                            at,
                            format!("`{}` is not one of {}", field.name, words.join(", ")),
                        ));
                    }
                },
                Holds::Strings => json!(self.strings(table, at, field.name)?),
                Holds::SomeOf { unset, .. } if !table.contains_key(field.name) => json!(unset),
                Holds::SomeOf { of, .. } => {
                    let named = self.strings(table, at, field.name)?;
                    if let Some(other) = named.iter().find(|word| !of.contains(&word.as_str())) {
                        return Err(self.invalid(
                            at,
                            format!(
                                "`{}` names '{other}', which is not one of {}",
                                field.name,
                                of.join(", ")
                            ),
                        ));
                    }
                    json!(named)
                }
                Holds::Named(inner) => {
                    let mut records = Map::new();
                    if let Some(named) = table.get(field.name) {
                        let at = format!("{}.{}", at.trim_end_matches(']'), field.name);
                        for (name, value) in self.object(named, &format!("{at}]"))? {
                            let at = format!("{at}.{name}]");
                            records.insert(name.clone(), self.inner(value, &at, inner)?);
                        }
                    }
                    Value::Object(records)
                }
                Holds::Table(inner) => match table.get(field.name) {
                    None => Value::Null,
                    Some(value) => {
                        let at = format!("{}.{}]", at.trim_end_matches(']'), field.name);
                        self.inner(value, &at, inner)?
                    }
                },
            };
            record.insert(field.projected.to_owned(), value);
        }
        Ok(record)
    }

    /// A table inside a record, holding nothing but these fields.
    fn inner(&self, value: &Value, at: &str, fields: &[Field]) -> Result<Value> {
        let value = self.object(value, at)?;
        let known: Vec<&str> = fields.iter().map(|field| field.name).collect();
        self.known(value, at, &known)?;
        Ok(Value::Object(self.record(value, at, fields)?))
    }

    /// One mapping, in the shape the nix projection gives it.
    fn mapping(&self, target: &Target, id: &str, value: &Value, at: &str) -> Result<Value> {
        let table = self.object(value, at)?;
        self.known(table, at, &["mode", "safix", target.side])?;
        let mode = self.required(table, at, "mode")?;
        let modes = modes(target);
        if !modes.contains(&mode) {
            return Err(self.invalid(at, format!("`mode` is not one of {}", modes.join(", "))));
        }
        let safix_at = format!("{at}.safix");
        let safix = self.object(
            table
                .get("safix")
                .ok_or_else(|| self.invalid(at, "`safix` is missing"))?,
            &safix_at,
        )?;
        self.known(safix, &safix_at, &["user", "name"])?;
        let user = self.required(safix, &safix_at, "user")?;
        let name = self.required(safix, &safix_at, "name")?;
        let side_at = format!("{at}.{}", target.side);
        let side = self.object(
            table
                .get(target.side)
                .ok_or_else(|| self.invalid(at, format!("`{}` is missing", target.side)))?,
            &side_at,
        )?;
        let mut known: Vec<&str> = target.address.iter().map(|field| field.name).collect();
        known.push("fields");
        self.known(side, &side_at, &known)?;
        let mut far = self.record(side, &side_at, target.address)?;
        far.insert(
            "fields".to_owned(),
            self.fields(side.get("fields"), &format!("{side_at}.fields"))?,
        );
        Ok(json!({
            "id": id,
            "mode": mode,
            "safix": { "user": user, "name": name },
            target.side: Value::Object(far),
        }))
    }

    /// The names one user holds, sorted.
    fn held(&self, user: &str) -> Vec<String> {
        self.placements
            .get(user)
            .and_then(Value::as_object)
            .map(|held| held.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The placements the named scopes list, each as its holder and its name.
    /// A declaration the store holds nothing for is placed nowhere, so a scope
    /// listing one adds nothing.
    fn scoped(&self, scopes: &[String]) -> BTreeSet<(String, String)> {
        let mut held = BTreeSet::new();
        for entry in scopes
            .iter()
            .filter_map(|scope| self.declarations.scopes.get(scope))
            .flatten()
        {
            for (profile, entries) in &self.declarations.profiles {
                let Some(storing) = entries.get(entry).and_then(|one| one.storing.as_ref()) else {
                    continue;
                };
                let placement = names::placement_name(entry, profile);
                held.extend(
                    storing
                        .custody
                        .holders()
                        .into_iter()
                        .map(|user| (user, placement.clone())),
                );
            }
        }
        held
    }

    /// The messages a target's rules give for its mappings, the way the
    /// target's nix module words them.
    fn rules(
        &self,
        target: &Target,
        settings: &Map<String, Value>,
        mappings: &[Value],
    ) -> Vec<String> {
        let mut messages: Vec<String> = (target.settings_refuse)(settings, !mappings.is_empty())
            .into_iter()
            .map(|problem| format!("{}{problem}", target.option))
            .collect();
        messages.extend(self.placement_rules(target, mappings));
        let mut by_address: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for m in mappings {
            by_address
                .entry(address(target, settings, m))
                .or_default()
                .push(at_pointer(m, "/id"));
        }
        for (entry, ids) in &by_address {
            if ids.len() > 1 {
                messages.push(format!(
                    "{}.mappings {} both name the entry {entry}",
                    target.option,
                    ids.join(" and ")
                ));
            }
        }
        for (at, m) in mappings.iter().enumerate() {
            let far = |m: &Value| m.get(target.side).cloned().unwrap_or(Value::Null);
            for other in mappings.iter().skip(at).skip(1) {
                let (named, others) = (
                    address(target, settings, m),
                    address(target, settings, other),
                );
                if named != others && (target.overlaps)(&far(m), &far(other)) {
                    messages.push(format!(
                        "{}.mappings {} and {} overlap: {named} and {others} name one variable in an environment both cover",
                        target.option,
                        at_pointer(m, "/id"),
                        at_pointer(other, "/id"),
                    ));
                }
            }
        }
        let storage = &self.declarations.storage;
        let roots = [
            storage.encrypted.as_str(),
            storage.plaintext_outputs.as_str(),
            storage.generator_records.as_str(),
        ];
        for m in mappings {
            messages.extend(mapping_rules(target, settings, m, &roots));
        }
        messages
    }

    /// Whether an entry a user holds is only an input to other generators.
    fn is_intermediary(&self, user: &str, name: &str) -> bool {
        self.placements
            .get(user)
            .and_then(|held| held.get(name))
            .is_some_and(is_intermediary)
    }

    /// Refuse a mirror that names an entry nothing stores.
    fn names_only_stored(&self, at: &str, mirror: &str, names: &[String]) -> Result<()> {
        let unstored = self.declarations.unstored();
        let Some(name) = names.iter().find(|name| unstored.contains(*name)) else {
            return Ok(());
        };
        Err(self.invalid(
            at,
            format!(
                "{mirror}.names names '{name}', which is declared stored = false: safix run asks for it each run, and no store holds or receives it"
            ),
        ))
    }

    /// The messages that follow from the entry a mapping names: one nobody
    /// holds, one a generator also produces, a public output one would write,
    /// one no store is ever offered.
    fn placement_rules(&self, target: &Target, mappings: &[Value]) -> Vec<String> {
        let at = |id: &str| format!("{}.mappings.{id}", target.option);
        let text = at_pointer;
        let mut messages = Vec::new();
        let mut sound = Vec::new();
        for m in mappings {
            let (id, user, name) = (
                text(m, "/id"),
                text(m, "/safix/user"),
                text(m, "/safix/name"),
            );
            match self.placements.get(&user).and_then(Value::as_object) {
                None => messages.push(format!(
                    "{} names the user '{user}', which flake.safix.users does not declare",
                    at(&id)
                )),
                Some(held) if !held.contains_key(&name) => messages.push(unheld(
                    &at(&id),
                    &user,
                    &name,
                    self.declarations.unstored().contains(&name),
                )),
                Some(held) => sound.push((m, held.get(&name))),
            }
        }
        for (m, placement) in &sound {
            let mode = text(m, "/mode");
            let pulls = mode == format!("{}-to-safix", target.word) || mode == "two-way";
            let generated = placement
                .and_then(|p| p.get("generator"))
                .is_some_and(|g| !g.is_null());
            if pulls && generated {
                messages.push(format!(
                    "{} is {mode} into flake.safix.users.{}.{}, which a generator also produces — two producers for one value, and the winner is whichever ran last",
                    at(&text(m, "/id")),
                    text(m, "/safix/user"),
                    text(m, "/safix/name"),
                ));
            }
        }
        for (m, placement) in &sound {
            let mode = text(m, "/mode");
            let held = |field: &str| {
                placement
                    .and_then(|p| p.get(field))
                    .is_some_and(|value| !value.is_null())
            };
            if (mode.ends_with("-to-safix") || mode == "two-way")
                && held("public")
                && !held("generator")
            {
                messages.push(format!(
                    "{} is {mode} into flake.safix.users.{}.{}, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted",
                    at(&text(m, "/id")),
                    text(m, "/safix/user"),
                    text(m, "/safix/name"),
                ));
            }
        }
        for (m, placement) in &sound {
            let mode = text(m, "/mode");
            if !mode.ends_with("-to-safix") && placement.is_some_and(is_intermediary) {
                messages.push(format!(
                    "{} is {mode} of flake.safix.users.{}.{}, which is intermediary and is never delivered",
                    at(&text(m, "/id")),
                    text(m, "/safix/user"),
                    text(m, "/safix/name"),
                ));
            }
        }
        messages
    }
}

/// The string at a JSON pointer, or nothing where it holds none.
fn at_pointer(record: &Value, pointer: &str) -> String {
    record
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// The messages that follow from one mapping alone.
fn mapping_rules(
    target: &Target,
    settings: &Map<String, Value>,
    m: &Value,
    roots: &[&str],
) -> Vec<String> {
    let at = |id: &str| format!("{}.mappings.{id}", target.option);
    let text = at_pointer;
    let mut messages = Vec::new();
    let id = text(m, "/id");
    if let Some(field) = target.companion
        && text(m, &format!("/{}/{field}", target.side)).ends_with(STATE_SUFFIX)
    {
        messages.push(format!(
                    "{} names the entry {}, and '{STATE_SUFFIX}' is the suffix safix reserves for the entry a two-way mapping records its last agreement in",
                    at(&id),
                    address(target, settings, m)
                ));
    }
    if let Some(why) = m.get(target.side).and_then(target.refuses) {
        messages.push(format!(
            "{} names '{}', which {why}",
            at(&id),
            address(target, settings, m)
        ));
    }
    let mode = text(m, "/mode");
    if let Some(why) = (target.mapping_refuses)(settings, m, roots) {
        messages.push(format!(
            "{} is {mode} for '{}', which {why}",
            at(&id),
            address(target, settings, m)
        ));
    }
    if let Some((_, why)) = target
        .refused_modes
        .iter()
        .find(|(refused, _)| *refused == mode)
    {
        messages.push(format!(
            "{} is {mode}, which the {} target cannot honour, because {why}",
            at(&id),
            target.word
        ));
    }
    if RESERVED_MAPPING_WORDS.contains(&id.as_str()) {
        messages.push(format!(
                    "{} is named '{id}', which sync and audit read as a target keyword rather than a mapping name",
                    at(&id)
                ));
    }
    for (field, channel) in FIELD_NAMES.iter().zip(target.channels) {
        let declared = m
            .pointer(&format!("/{}/fields/{field}", target.side))
            .filter(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
        let Some(declared) = declared else {
            continue;
        };
        if channel == Channel::Unsupported {
            messages.push(format!(
                "{} declares the field '{field}', which the {} target cannot carry",
                at(&id),
                target.word
            ));
        } else if channel == Channel::Argv && declared.get("entry").is_some() {
            messages.push(format!(
                        "{} sources the field '{field}' from another entry, and {} carries that field in an argument vector, where a secret value may not travel",
                        at(&id),
                        target.word
                    ));
        }
    }
    messages
}

fn modes(target: &Target) -> Vec<String> {
    vec![
        format!("safix-to-{}", target.word),
        format!("{}-to-safix", target.word),
        "two-way".to_owned(),
        "backup".to_owned(),
    ]
}

/// The address one mapping names, as its target's reports name it.
fn address(target: &Target, settings: &Map<String, Value>, m: &Value) -> String {
    (target.names)(settings, m.get(target.side).unwrap_or(&Value::Null))
}

/// A glob over a name: `*` any run of characters, `?` one.
fn glob(pattern: &[char], name: &[char]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some(('*', rest)), _) => {
            glob(rest, name)
                || name
                    .split_first()
                    .is_some_and(|(_, tail)| glob(pattern, tail))
        }
        (Some(('?', rest)), Some((_, tail))) => glob(rest, tail),
        (Some((p, rest)), Some((n, tail))) if p == n => glob(rest, tail),
        _ => false,
    }
}

fn substitute(value: &Value, user: &str, name: &str) -> Value {
    match value {
        Value::String(text) => Value::String(text.replace("{user}", user).replace("{name}", name)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| substitute(v, user, name)).collect())
        }
        Value::Object(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.clone(), substitute(v, user, name)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Every store record, in the shape the nix projection gives it and under the
/// name of its attribute, with every mirror expanded.
///
/// # Errors
///
/// `safix::declaration_invalid` for a malformed table, a mapping or expansion
/// a target's rules refuse, and a mirror naming an undeclared user or scope,
/// covering nobody, or naming no target.
pub(crate) fn project(
    declarations: &Declarations,
    placements: &Value,
) -> Result<BTreeMap<&'static str, Value>> {
    let empty = Map::new();
    let tables = &declarations.stores;
    let reader = Reader {
        file: &declarations.file,
        placements: placements.as_object().unwrap_or(&empty),
        declarations,
    };
    let none = Value::Object(Map::new());

    let mut records = BTreeMap::new();
    let mut hand: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
    for target in targets() {
        let at = format!("[{}]", target.table);
        let table = reader.object(tables.get(target.table).unwrap_or(&none), &at)?;
        let mut known: Vec<&str> = target.settings.iter().map(|field| field.name).collect();
        known.push("mappings");
        reader.known(table, &at, &known)?;
        let mut mappings = Vec::new();
        if let Some(declared) = table.get("mappings") {
            let declared = reader.object(declared, &format!("{at} mappings"))?;
            for (id, value) in declared {
                mappings.push(reader.mapping(
                    target,
                    id,
                    value,
                    &format!("[{}.mappings.{id}]", target.table),
                )?);
            }
        }
        let record = reader.record(table, &at, target.settings)?;
        if let Some(first) = reader.rules(target, &record, &mappings).into_iter().next() {
            return Err(reader.invalid(&at, first));
        }
        records.insert(target.table, record);
        hand.insert(target.table, mappings);
    }

    let mirrored = expand(
        &reader,
        tables.get(MIRRORS).unwrap_or(&none),
        &hand,
        &records,
    )?;
    for target in targets() {
        let mut mappings = hand.remove(target.table).unwrap_or_default();
        mappings.extend(mirrored.get(target.table).cloned().unwrap_or_default());
        if let Some(record) = records.get_mut(target.table) {
            record.insert("mappings".to_owned(), Value::Array(mappings));
        }
    }
    let stores: Map<String, Value> = StoreTarget::ALL
        .iter()
        .filter_map(|target| {
            let target = registered(*target);
            let record = records.remove(target.table).unwrap_or_default();
            let empty = record
                .get("mappings")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            (!(target.omitted_when_empty && empty))
                .then(|| (target.word.to_owned(), uniform(target, record)))
        })
        .collect();
    let mut projected: BTreeMap<&'static str, Value> = records
        .into_iter()
        .map(|(table, record)| (table, Value::Object(record)))
        .collect();
    projected.insert("stores", Value::Object(stores));
    Ok(projected)
}

/// One registered target's record in the shape every target under
/// `flake.safix.lib.stores` is projected in, which `crate::target_report`
/// reads: the settings apart, and each mapping's far side as `store` with its
/// `fields` beside it.
fn uniform(target: &Target, mut settings: Map<String, Value>) -> Value {
    let mappings = match settings.remove("mappings") {
        Some(Value::Array(mappings)) => mappings,
        _ => Vec::new(),
    };
    let mappings: Vec<Value> = mappings
        .into_iter()
        .map(|mut mapping| {
            if let Some(mapping) = mapping.as_object_mut()
                && let Some(Value::Object(mut side)) = mapping.remove(target.side)
            {
                mapping.insert(
                    "fields".to_owned(),
                    side.remove("fields").unwrap_or(Value::Null),
                );
                mapping.insert("store".to_owned(), Value::Object(side));
            }
            mapping
        })
        .collect();
    json!({ "settings": settings, "mappings": mappings })
}

fn include_group(
    reader: &Reader<'_>,
    table: &Map<String, Value>,
    at: &str,
    users: &mut Vec<String>,
) -> Result<()> {
    if let Some(group) = table.get("group") {
        let fleet = &reader.declarations.fleet;
        let group = group
            .as_str()
            .filter(|g| fleet.groups.contains_key(*g))
            .ok_or_else(|| reader.invalid(at, "unknown mirror group"))?;
        users.extend(
            fleet
                .expanded(group)
                .into_iter()
                .filter(|n| reader.declarations.users.contains_key(*n))
                .map(str::to_owned),
        );
        users.sort();
        users.dedup();
    }
    Ok(())
}

fn mirror_scopes(
    reader: &Reader<'_>,
    table: &Map<String, Value>,
    at: &str,
    where_: &str,
) -> Result<Option<BTreeSet<(String, String)>>> {
    if !table.contains_key("scopes") {
        return Ok(None);
    }
    let scopes = reader.strings(table, at, "scopes")?;
    if let Some(unknown) = scopes
        .iter()
        .find(|scope| !reader.declarations.scopes.contains_key(*scope))
    {
        return Err(reader.invalid(
            at,
            format!("{where_}.scopes names '{unknown}', which [scopes] does not declare"),
        ));
    }
    Ok(Some(reader.scoped(&scopes)))
}

/// Every mirror's mappings, per target, sorted by id; refused as the nix
/// expansion refuses them.
fn expand(
    reader: &Reader<'_>,
    mirrors: &Value,
    hand: &BTreeMap<&'static str, Vec<Value>>,
    settings: &BTreeMap<&'static str, Map<String, Value>>,
) -> Result<BTreeMap<&'static str, Vec<Value>>> {
    let mirrors = reader.object(mirrors, "[mirrors]")?;
    let mut expanded: BTreeMap<&'static str, BTreeMap<String, Value>> = BTreeMap::new();
    let mut known: Vec<&str> = vec!["users", "names", "scopes", "group"];
    known.extend(targets().map(|t| t.table));
    for (mirror, value) in mirrors {
        let at = format!("[mirrors.{mirror}]");
        let table = reader.object(value, &at)?;
        reader.known(table, &at, &known)?;
        let mut users = reader.strings(table, &at, "users")?;
        let names = match table.get("names") {
            None => vec!["*".to_owned()],
            Some(_) => reader.strings(table, &at, "names")?,
        };
        let where_ = format!("flake.safix.mirrors.{mirror}");
        if let Some(stranger) = users
            .iter()
            .find(|u| !reader.declarations.users.contains_key(*u))
        {
            return Err(reader.invalid(
                &at,
                format!(
                    "{where_}.users names '{stranger}', which flake.safix.users does not declare"
                ),
            ));
        }
        include_group(reader, table, &at, &mut users)?;
        reader.names_only_stored(&at, &where_, &names)?;
        let within = mirror_scopes(reader, table, &at, &where_)?;
        if users.is_empty() && !table.contains_key("group") {
            return Err(reader.invalid(&at, format!("{where_} covers no user: declare users")));
        }
        if !targets().any(|t| table.contains_key(t.table)) {
            return Err(reader.invalid(
                &at,
                format!(
                    "{where_} names no target: declare at least one of {}",
                    targets()
                        .map(|target| target.table)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        let people: BTreeSet<&String> = users.iter().collect();
        let patterns: Vec<Vec<char>> = names.iter().map(|p| p.chars().collect()).collect();
        for target in targets() {
            let Some(leg) = table.get(target.table) else {
                continue;
            };
            let leg_at = format!("[mirrors.{mirror}.{}]", target.table);
            let leg_table = reader.object(leg, &leg_at)?;
            reader.known(leg_table, &leg_at, &["mode", target.side])?;
            for user in &people {
                for name in reader.held(user) {
                    let chars: Vec<char> = name.chars().collect();
                    let covered = patterns.iter().any(|p| glob(p, &chars))
                        && within
                            .as_ref()
                            .is_none_or(|pairs| pairs.contains(&((*user).clone(), name.clone())));
                    if !covered || reader.is_intermediary(user, &name) {
                        continue;
                    }
                    let id = format!("{mirror}.{user}.{name}");
                    let mut raw = Map::new();
                    raw.insert(
                        "mode".to_owned(),
                        leg_table.get("mode").cloned().unwrap_or(Value::Null),
                    );
                    raw.insert("safix".to_owned(), json!({ "user": user, "name": name }));
                    raw.insert(
                        target.side.to_owned(),
                        substitute(
                            leg_table.get(target.side).unwrap_or(&Value::Null),
                            user,
                            &name,
                        ),
                    );
                    let mapping = reader.mapping(target, &id, &Value::Object(raw), &leg_at)?;
                    expanded
                        .entry(target.table)
                        .or_default()
                        .insert(id, mapping);
                }
            }
        }
    }
    judge_expansion(reader, expanded, hand, settings)
}

/// The expansion, refused where an id collides with a hand-written mapping or
/// where a target's rules over both together name an expanded mapping.
fn judge_expansion(
    reader: &Reader<'_>,
    mut expanded: BTreeMap<&'static str, BTreeMap<String, Value>>,
    hand: &BTreeMap<&'static str, Vec<Value>>,
    settings: &BTreeMap<&'static str, Map<String, Value>>,
) -> Result<BTreeMap<&'static str, Vec<Value>>> {
    let mut result = BTreeMap::new();
    for target in targets() {
        let mirrored: Vec<Value> = expanded
            .remove(target.table)
            .map(|m| m.into_values().collect())
            .unwrap_or_default();
        if mirrored.is_empty() {
            continue;
        }
        let own = hand.get(target.table).cloned().unwrap_or_default();
        for m in &mirrored {
            let id = m.get("id").and_then(Value::as_str).unwrap_or("");
            if own
                .iter()
                .any(|h| h.get("id").and_then(Value::as_str) == Some(id))
            {
                return Err(reader.invalid(
                    "[mirrors]",
                    format!(
                        "flake.safix.mirrors.{} expands to the {} mapping '{id}', which {}.mappings already declares",
                        id.split('.').next().unwrap_or(""),
                        target.table,
                        target.option
                    ),
                ));
            }
        }
        let mut together = own;
        together.extend(mirrored.iter().cloned());
        let Some(settings) = settings.get(target.table) else {
            continue;
        };
        // The hand-written mappings passed these rules alone, so whatever is
        // refused now is the expansion's doing.
        if let Some(message) = reader.rules(target, settings, &together).into_iter().next() {
            return Err(reader.invalid(
                "[mirrors]",
                format!("an expanded mapping is refused: {message}"),
            ));
        }
        result.insert(target.table, mirrored);
    }
    Ok(result)
}

/// Why a mapping cannot name `name`, which `user` does not hold.
fn unheld(at: &str, user: &str, name: &str, unstored: bool) -> String {
    if unstored {
        format!(
            "{at} names '{name}', which is declared stored = false: safix run asks for it each run, and no store holds or receives it"
        )
    } else {
        format!("{at} names the secret '{name}', which flake.safix.users.{user} does not hold")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, name: &str) -> bool {
        glob(
            &pattern.chars().collect::<Vec<_>>(),
            &name.chars().collect::<Vec<_>>(),
        )
    }

    /// One record's schema: a closed table of its fields and `beside`.
    fn table_schema(fields: &[Field], beside: &[(&str, Value)], required: &[&str]) -> Value {
        let mut properties = Map::new();
        let mut needed: Vec<Value> = required.iter().map(|name| json!(name)).collect();
        for field in fields {
            let schema = match field.holds {
                Holds::Table(inner) => table_schema(inner, &[], &[]),
                Holds::Names => json!({
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                }),
                Holds::OneOf(words) => json!({ "enum": words }),
                Holds::Flag => json!({ "type": "boolean" }),
                Holds::Strings => json!({ "type": "array", "items": { "type": "string" } }),
                Holds::SomeOf { of, .. } => {
                    json!({ "type": "array", "items": { "enum": of } })
                }
                Holds::Named(inner) => json!({
                    "type": "object",
                    "additionalProperties": table_schema(inner, &[], &[]),
                }),
                _ => json!({ "type": "string" }),
            };
            if matches!(field.holds, Holds::Required | Holds::Names) {
                needed.push(json!(field.name));
            }
            properties.insert(field.name.to_owned(), schema);
        }
        for (name, schema) in beside {
            properties.insert((*name).to_owned(), schema.clone());
        }
        let mut table = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": properties,
        });
        if !needed.is_empty()
            && let Some(table) = table.as_object_mut()
        {
            table.insert("required".to_owned(), Value::Array(needed));
        }
        table
    }

    /// The editor schema's tables for every target are the ones its
    /// registration reads, so a target registered without them, or a field
    /// added to one side alone, fails here with the text to write.
    #[test]
    fn the_editor_schema_describes_every_registered_target() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../../schema/declaration-file.schema.json"
        ))
        .unwrap();
        let reference = |name: &str| json!({ "$ref": format!("#/$defs/{name}") });
        for target in targets() {
            let table = target.table;
            // An editor offers no mode the target refuses.
            let served: Vec<String> = modes(target)
                .into_iter()
                .filter(|mode| {
                    !target
                        .refused_modes
                        .iter()
                        .any(|(refused, _)| refused == mode)
                })
                .collect();
            let mode = json!({ "enum": served });
            let side = reference(&format!("{table}Side"));
            let expected = [
                (
                    format!("/$defs/{table}Side"),
                    table_schema(target.address, &[("fields", reference("storeFields"))], &[]),
                ),
                (
                    format!("/$defs/{table}Mapping"),
                    table_schema(
                        &[],
                        &[
                            ("mode", mode.clone()),
                            ("safix", reference("storeSafixSide")),
                            (target.side, side.clone()),
                        ],
                        &["mode", "safix", target.side],
                    ),
                ),
                (
                    format!("/$defs/{table}MirrorLeg"),
                    table_schema(
                        &[],
                        &[("mode", mode), (target.side, side)],
                        &["mode", target.side],
                    ),
                ),
                (
                    format!("/$defs/{table}"),
                    table_schema(
                        target.settings,
                        &[(
                            "mappings",
                            json!({
                                "type": "object",
                                "additionalProperties": reference(&format!("{table}Mapping")),
                            }),
                        )],
                        &[],
                    ),
                ),
                (format!("/properties/{table}"), reference(table)),
                (
                    format!("/$defs/mirror/properties/{table}"),
                    reference(&format!("{table}MirrorLeg")),
                ),
            ];
            for (at, expected) in expected {
                assert_eq!(schema.pointer(&at), Some(&expected), "{at}: {expected:#}");
            }
        }
    }

    #[test]
    fn a_glob_matches_the_whole_name() {
        assert!(matches("api-*", "api-key"));
        assert!(matches("api-*", "api-"));
        assert!(!matches("api-*", "xapi-key"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("a.c", "abc"));
        assert!(matches("*", ""));
    }

    /// The words `flake.safix.lib.stores` has for a file ending in `tables`.
    fn projected_stores(tables: &str) -> Vec<String> {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
             [users.alice]\nrecipient = \"age1alice\"\n\
             [profiles.default]\ntoken = {{ held_by = \"alice\" }}\n{tables}"
        );
        let file = super::super::parse::parse_named(&text, "safix.toml").unwrap();
        let declarations = Declarations::from_file(file).unwrap();
        let projection = super::super::resolve(&declarations).unwrap();
        projection
            .json(crate::nix::Attribute::Stores)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn a_target_omitted_when_empty_is_projected_only_with_a_mapping() {
        let without = projected_stores("");
        assert!(without.contains(&String::from("cloudflare")));
        assert!(!without.contains(&String::from("cloudflare-worker")));
        assert!(!without.contains(&String::from("vercel")));
        assert_eq!(projected_stores("[vercel]\n"), without);

        let with = projected_stores(
            "[vercel.mappings.t]\nmode = \"backup\"\n\
             safix = { user = \"alice\", name = \"token\" }\n\
             vercel = { project = \"web\", name = \"TOKEN\", targets = [\"production\"] }\n",
        );
        assert!(with.contains(&String::from("vercel")));
        assert!(!with.contains(&String::from("cloudflare-worker")));
    }

    #[test]
    fn gitlab_and_heroku_are_projected_only_with_a_mapping() {
        let without = projected_stores("[gitlab]\nprefix = \"A\"\n");
        assert_eq!(without, projected_stores(""));
        assert!(without.contains(&String::from("fly")));
        assert!(!without.contains(&String::from("gitlab")));
        assert!(!without.contains(&String::from("heroku")));
        let with = projected_stores(
            "[heroku.mappings.t]\nmode = \"backup\"\n\
             safix = { user = \"alice\", name = \"token\" }\n\
             heroku = { app = \"web\", name = \"TOKEN\" }\n",
        );
        assert!(with.contains(&String::from("heroku")));
        assert!(!with.contains(&String::from("gitlab")));
    }

    fn scoped_mirror(mirror: &str) -> Result<Vec<String>> {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
             [users.alice]\nrecipient = \"age1alice\"\n\
             [users.bob]\nrecipient = \"age1bob\"\n\
             [profiles.default]\n\
             host = {{ held_by = \"alice\" }}\n\
             token = {{ held_by = \"alice\" }}\n\
             foreign = {{ held_by = \"bob\" }}\n\
             outside = {{ held_by = \"alice\" }}\n\
             url = {{ composed = \"https://${{HOST}}\" }}\n\
             [scopes.deploy]\nsecrets = [\"host\", \"token\", \"foreign\", \"url\"]\n\
             [mirrors.m]\nusers = [\"alice\"]\n{mirror}\n\
             pass = {{ mode = \"backup\", pass = {{ path = \"{{user}}/{{name}}\" }} }}\n"
        );
        let file = super::super::parse::parse_named(&text, "safix.toml")?;
        let declarations = Declarations::from_file(file)?;
        let projection = super::super::resolve(&declarations)?;
        let pass = projection.json(crate::nix::Attribute::Pass);
        Ok(pass
            .pointer("/mappings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("id")?.as_str().map(str::to_owned))
            .collect())
    }

    /// The scope lists an entry bob holds and one that is composed and stored
    /// nowhere; neither yields a mapping for alice.
    #[test]
    fn a_scoped_mirror_covers_the_stored_entries_its_users_hold() {
        assert_eq!(
            scoped_mirror("scopes = [\"deploy\"]").unwrap(),
            ["m.alice.host", "m.alice.token"]
        );
        assert_eq!(
            scoped_mirror("scopes = [\"deploy\"]\nnames = [\"t*\", \"o*\"]").unwrap(),
            ["m.alice.token"]
        );
        assert_eq!(scoped_mirror("scopes = []").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_mirror_naming_an_undeclared_scope_is_refused() {
        let refused = scoped_mirror("scopes = [\"nightly\"]").unwrap_err();
        assert!(matches!(refused, Error::DeclarationInvalid { .. }));
        assert!(refused.to_string().contains("'nightly'"), "{refused}");
    }

    #[test]
    fn a_later_file_replaces_a_mapping_by_name_and_keeps_the_others() {
        let mut base = BTreeMap::from([(
            "pass".to_owned(),
            json!({ "store": "/a", "mappings": { "one": 1, "two": 2 } }),
        )]);
        overlay(
            &mut base,
            BTreeMap::from([(
                "pass".to_owned(),
                json!({ "mappings": { "two": 22, "three": 3 } }),
            )]),
        );
        assert_eq!(
            base.get("pass").cloned().unwrap_or_default(),
            json!({ "store": "/a", "mappings": { "one": 1, "two": 22, "three": 3 } })
        );
    }
}
