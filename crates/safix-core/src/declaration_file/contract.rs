//! `safix.lib.contract`: what each declaration promises its consumer, per
//! profile, beside where its value is placed.

use serde_json::{Map, Value, json};

use super::merge::{Declarations, Effective};
use super::names;

/// The contract of no declaration file.
pub(crate) fn empty() -> Value {
    json!({ "project": null, "profiles": {}, "scopes": {}, "redactedScopes": [] })
}

fn declaration(profile: &str, entry: &str, one: &Effective) -> Value {
    let (placement, holders) = match &one.storing {
        Some(storing) => (
            Value::String(names::placement_name(entry, profile)),
            json!(storing.custody.holders()),
        ),
        None => (Value::Null, json!([])),
    };
    let extract = one.extract.as_ref().map(|extract| {
        json!({
            "format": extract.format,
            "pointer": extract.pointer,
            "from": extract.from,
        })
    });
    let generate = one.generating.as_ref().map(|generating| {
        if generating.written.table {
            super::resolve::options_json(&generating.written.options)
        } else {
            Value::Bool(true)
        }
    });
    let mut contract = json!({
        "placement": placement,
        "holders": holders,
        "variable": one.variable,
        "description": one.description,
        "required": one.required,
        "presence": { "atLeastOne": one.at_least_one, "exactlyOne": one.exactly_one },
        "default": one.default,
        "type": one.kind,
        "generate": generate,
        "asPath": one.as_path,
        "redact": one.redact,
        "composed": one.composed,
        "encoding": one.encoding,
        "extract": extract,
    });
    // Present only where declared, so that every other contract stays the one
    // a reader without these fields accepts.
    if let Some(fields) = contract.as_object_mut() {
        if let Some(asking) = &one.asking {
            let prompt = if asking.table {
                json!({ "type": asking.kind, "description": asking.description })
            } else {
                Value::Bool(true)
            };
            fields.insert("prompt".to_owned(), prompt);
        }
        if one.unstored {
            fields.insert("stored".to_owned(), Value::Bool(false));
        }
        if let Some(conversion) = &one.conversion {
            fields.insert(
                "conversion".to_owned(),
                json!({
                    "type": conversion.kind.as_str(),
                    "format": conversion.format.as_str(),
                    "from": conversion.from,
                }),
            );
        }
    }
    contract
}

/// The contract of one set of declarations.
pub(crate) fn of(declarations: &Declarations) -> Value {
    let profiles: Map<String, Value> = declarations
        .profiles
        .iter()
        .map(|(profile, entries)| {
            let entries: Map<String, Value> = entries
                .iter()
                .map(|(entry, one)| (entry.clone(), declaration(profile, entry, one)))
                .collect();
            (profile.clone(), Value::Object(entries))
        })
        .collect();
    json!({
        "project": {
            "name": declarations.project.name,
            "revision": declarations.project.revision,
        },
        "profiles": profiles,
        "scopes": declarations.scopes,
        "redactedScopes": declarations.redacted_scopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Contract;

    fn contract(body: &str) -> Contract {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n[users.alice]\nrecipient = \"age1x\"\n{body}"
        );
        let file = super::super::parse::parse_named(&text, "safix.toml").unwrap();
        let declarations = Declarations::from_file(file).unwrap();
        serde_json::from_value(of(&declarations)).unwrap()
    }

    #[test]
    fn a_defaulted_declaration_is_optional_and_carries_its_default() {
        let contract = contract("[profiles.default]\nPORT = { default = \"8080\" }\n");
        let port = contract.entry("default", "port").unwrap();
        assert!(!port.required);
        assert_eq!(port.default.as_deref(), Some("8080"));
        assert_eq!(port.placement.as_deref(), Some("port"));
        assert_eq!(port.holders, ["alice"]);
    }

    #[test]
    fn a_presence_grouped_declaration_names_its_group() {
        let contract = contract(
            "[profiles.default]\nA = { required = { at_least_one = \"creds\" } }\nB = { required = { at_least_one = \"creds\" } }\n",
        );
        let a = contract.entry("default", "a").unwrap();
        assert_eq!(a.presence.at_least_one, ["creds"]);
        assert_eq!(a.presence.exactly_one, Vec::<String>::new());
    }

    #[test]
    fn a_composed_declaration_is_placed_nowhere() {
        let contract =
            contract("[profiles.default]\nHOST = {}\nURL = { composed = \"https://${HOST}\" }\n");
        let url = contract.entry("default", "url").unwrap();
        assert_eq!(url.placement, None);
        assert_eq!(url.holders, Vec::<String>::new());
        assert_eq!(url.composed.as_deref(), Some("https://${HOST}"));
    }

    #[test]
    fn an_inheriting_declaration_is_placed_under_its_own_profile() {
        let contract = contract(
            "[profiles.default]\nTOKEN = { description = \"token\" }\n[profiles.production]\n",
        );
        let token = contract.entry("production", "token").unwrap();
        assert_eq!(token.placement.as_deref(), Some("token--production"));
        assert_eq!(token.description.as_deref(), Some("token"));
    }
}
