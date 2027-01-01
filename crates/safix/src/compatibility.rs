//! One row per alternative: adding an option must not split two compatible flags
//! across forms that can no longer be used together.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use safix_core::{Code, check::FindingCode};

use crate::grammar::{ALL, Flag, GLOBALS, Kind, TARGETS};
use crate::json::RefusalDocument;
use crate::reporter::Refusal;

type Row = BTreeSet<String>;
type Contract = BTreeMap<String, Vec<Row>>;

fn kind(row: &mut Row, key: &str, value: Kind) {
    if let Kind::Words(words) = value {
        row.extend(words.iter().map(|word| format!("{key}={word}")));
    } else {
        row.insert(format!("{key}:{value:?}"));
    }
}

fn flags(options: &[Flag]) -> Row {
    let mut row = Row::new();
    for flag in options {
        let mut key = flag.spelling.to_owned();
        if flag.repeatable {
            key.push('*');
        }
        if flag.joined {
            key.push('+');
        }
        if !flag.offered {
            key.push('!');
        }
        if let Some(value) = flag.value {
            kind(&mut row, &key, value);
        } else {
            row.insert(key);
        }
    }
    row
}

fn contract() -> Contract {
    let mut result = Contract::new();
    result.insert("global flags".into(), vec![flags(GLOBALS)]);
    result.insert(
        "targets".into(),
        vec![TARGETS.iter().map(ToString::to_string).collect()],
    );
    for verb in ALL {
        for form in verb.forms {
            let mut row = flags(form.flags);
            row.insert(format!("flags_first:{}", form.flags_first));
            row.insert(format!("repeats_last:{}", form.repeats_last));
            for (index, slot) in form.slots.iter().enumerate() {
                kind(&mut row, &index.to_string(), *slot);
            }
            result.entry(verb.name.into()).or_default().push(row);
        }
    }
    let mut codes = Row::new();
    codes.extend(Code::ALL.iter().map(|code| format!("{code:?}:{code}")));
    codes.extend(
        FindingCode::ALL
            .iter()
            .map(|code| format!("{code:?}:{code}")),
    );
    for refusal in [
        Refusal::Usage { form: "" },
        Refusal::UnknownSubcommand {
            subcommand: String::new(),
        },
        Refusal::HostNeedsHostname,
        Refusal::UnknownOption {
            option: String::new(),
        },
        Refusal::OptionNeedsValue {
            option: String::new(),
        },
        Refusal::UnknownSchema {
            name: String::new(),
        },
        Refusal::NotACount {
            option: String::new(),
            value: String::new(),
        },
    ] {
        let code = RefusalDocument::of(&refusal).code;
        codes.insert(format!("{refusal:?}:{code}"));
    }
    result.insert("codes".into(), vec![codes]);
    result
}

const PATH: &str = "tests/support/compatibility.json";

#[test]
#[ignore = "records the reviewed release floor"]
fn record_contract() {
    let text = serde_json::to_string_pretty(&contract()).unwrap();
    fs::write(PATH, format!("{text}\n")).unwrap();
}

#[test]
fn preserves_command_forms_and_codes() {
    let floor: Contract = serde_json::from_slice(&fs::read(PATH).unwrap()).unwrap();
    let current = contract();
    for (name, forms) in floor {
        for old in forms {
            let candidates = current.get(&name).expect("removed command or code table");
            let missing = candidates
                .iter()
                .map(|new| old.difference(new).collect::<Vec<_>>())
                .min_by_key(Vec::len)
                .unwrap();
            assert!(missing.is_empty(), "{name}: removed or changed {missing:?}");
        }
    }
}
