use super::{BTreeSet, Parts, Value};
use std::fmt::Write as _;

pub(in crate::signing) fn difference(before: &Parts, after: &Parts) -> String {
    let mut text = String::new();
    for path in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let old = before.get(path);
        let new = after.get(path);
        if old == new {
            continue;
        }
        let _ = writeln!(text, "{path:?}:");
        if let Some(target) = path
            .strip_prefix("mapping/")
            .and_then(|s| s.split('/').next())
        {
            for (label, side) in [("old", old), ("new", new)] {
                if let Some(rule) = side {
                    destination(&mut text, label, target, rule);
                } else {
                    let _ = writeln!(text, "  {label}: absent");
                }
            }
        } else {
            change(&mut text, "", old, new);
        }
    }
    text
}

fn destination(text: &mut String, label: &str, target: &str, rule: &Value) {
    let map = &rule["mapping"];
    let source = &map["safix"];
    let mode = map
        .get("mode")
        .or_else(|| map.get("direction"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (action, prep) = if mode.starts_with("safix-to-") || mode == "export" {
        ("sends", "to")
    } else if mode.ends_with("-to-safix") || mode == "import" {
        ("reads", "from")
    } else {
        ("syncs", "with")
    };
    let _ = write!(
        text,
        "  {label}: {action} {}.{} {prep} {target:?} ({mode:?})",
        source["user"], source["name"]
    );
    fields(text, "", &rule["settings"]);
    if let Some(mapping) = map.as_object() {
        for (field, value) in mapping {
            if !matches!(field.as_str(), "safix" | "id" | "mode" | "direction") {
                fields(text, field, value);
            }
        }
    }
    text.push('\n');
}

fn fields(text: &mut String, field: &str, value: &Value) {
    if let Some(object) = value.as_object() {
        for (name, v) in object {
            let path = if field.is_empty() {
                name.clone()
            } else {
                format!("{field}.{name}")
            };
            fields(text, &path, v);
        }
    } else if !value.is_null() {
        let _ = write!(text, ", {field:?} {value}");
    }
}

fn change(text: &mut String, field: &str, old: Option<&Value>, new: Option<&Value>) {
    if old == new {
        return;
    }
    if let (Some(Value::Object(a)), Some(Value::Object(b))) = (old, new) {
        for name in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            let path = if field.is_empty() {
                name.clone()
            } else {
                format!("{field}.{name}")
            };
            change(text, &path, a.get(name), b.get(name));
        }
        return;
    }
    if !field.is_empty() {
        let _ = writeln!(text, "  {field:?}:");
    }
    if let (Some(Value::String(a)), Some(Value::String(b))) = (old, new)
        && (a.contains('\n') || b.contains('\n'))
    {
        let a: Vec<_> = a.split_inclusive('\n').collect();
        let b: Vec<_> = b.split_inclusive('\n').collect();
        let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let end = a
            .iter()
            .skip(start)
            .rev()
            .zip(b.iter().skip(start).rev())
            .take_while(|(x, y)| x == y)
            .count();
        for (label, lines) in [("old", a), ("new", b)] {
            let count = lines.len().saturating_sub(start).saturating_sub(end);
            if count == 0 {
                let _ = writeln!(text, "    {label}: no lines");
            }
            for (i, line) in lines.iter().enumerate().skip(start).take(count) {
                let _ = writeln!(text, "    {label} line {}: {line:?}", i.saturating_add(1));
            }
        }
        return;
    }
    for (label, side) in [("old", old), ("new", new)] {
        if let Some(value) = side {
            let _ = writeln!(text, "    {label}: {value}");
        } else {
            let _ = writeln!(text, "    {label}: absent");
        }
    }
}
