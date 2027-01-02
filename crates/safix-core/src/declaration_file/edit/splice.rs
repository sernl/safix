//! Use the parser's byte ranges, not a re-serialization: line endings, quoted
//! keys, trailing commas and comments belong to the author.

use std::ops::Range;

use toml_edit::{Document, Item, TableLike, Value};

use crate::declaration::{Edit, Removal};
use crate::declaration_file::FILE_NAME;
use crate::{Error, Result};

fn invalid() -> Error {
    Error::DeclarationInvalid {
        file: FILE_NAME.to_owned(),
        table: "the declaration to edit".to_owned(),
        rule: "cannot locate the field unambiguously; edit it by hand".to_owned(),
    }
}

fn next(position: usize) -> Result<usize> {
    position.checked_add(1).ok_or_else(invalid)
}

fn parsed(text: &str) -> Result<Document<&str>> {
    Document::parse(text).map_err(|_| invalid())
}

fn table<'a>(doc: &'a Document<&str>, path: &[&str]) -> Option<&'a dyn TableLike> {
    path.iter()
        .try_fold(doc.as_table() as &dyn TableLike, |at, key| {
            at.get(key)?.as_table_like()
        })
}

fn slice(text: &str, range: Range<usize>) -> Result<&str> {
    text.get(range).ok_or_else(invalid)
}

fn replace(text: &str, range: Range<usize>, value: &str) -> Result<String> {
    let before = slice(text, 0..range.start)?;
    let after = slice(text, range.end..text.len())?;
    Ok(format!("{before}{value}{after}"))
}

fn newline(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn quoted(value: &str, example: &str) -> String {
    if value.contains(['\'', '"', '\\']) || value.chars().any(char::is_control) {
        return Value::from(value).to_string();
    }
    let quote = ["'''", "\"\"\"", "'", "\""]
        .into_iter()
        .find(|quote| example.starts_with(quote))
        .unwrap_or("\"");
    format!("{quote}{value}{quote}")
}

pub(crate) fn insert(text: &str, path: &[&str], key: &str, value: &str) -> Result<String> {
    let doc = parsed(text)?;
    let mut at = doc.as_table() as &dyn TableLike;
    let mut explicit = None;
    let mut inline = None;
    let mut depth = 0;
    let mut dotted = false;
    for (index, part) in path.iter().enumerate() {
        let Some(item) = at.get(part) else { break };
        at = item.as_table_like().ok_or_else(invalid)?;
        if let Some(t) = item.as_inline_table() {
            if !t.is_dotted() {
                inline = Some(t);
                depth = next(index)?;
            }
        } else if let Some(t) = item.as_table() {
            dotted = t.is_dotted();
            if !t.is_implicit() && !dotted {
                explicit = t.span();
                depth = next(index)?;
            }
        }
    }
    let field = path
        .get(depth..)
        .ok_or_else(invalid)?
        .iter()
        .fold(String::new(), |mut s, name| {
            s.push_str(name);
            s.push('.');
            s
        });
    let nl = newline(text);
    if let Some(t) = inline {
        let start = next(t.span().ok_or_else(invalid)?.start)?;
        let separator = if t.is_empty() { "" } else { "," };
        return replace(
            text,
            start..start,
            &format!(" {field}{key} = {value}{separator}"),
        );
    }
    if !field.is_empty() && !dotted {
        let separator = if text.ends_with('\n') { "" } else { nl };
        return Ok(format!(
            "{text}{separator}{nl}[{}]{nl}{key} = {value}{nl}",
            path.join(".")
        ));
    }
    let position = if let Some(span) = explicit {
        let header = slice(text, span.start..text.len())?;
        let Some(end) = header.find('\n') else {
            return Ok(format!("{text}{nl}{field}{key} = {value}"));
        };
        next(span.start.checked_add(end).ok_or_else(invalid)?)?
    } else {
        0
    };
    replace(
        text,
        position..position,
        &format!("{field}{key} = {value}{nl}"),
    )
}

pub(crate) fn add_user(text: &str, user: &str, recipient: &str) -> Result<String> {
    insert(
        text,
        &["users", user],
        "recipient",
        &Value::from(recipient).to_string(),
    )
}

pub(crate) fn recovery_key(text: &str, user: &str, anchor: &str) -> Result<Option<String>> {
    let doc = parsed(text)?;
    Ok(table(&doc, &["users", user, "recovery_recipients", anchor])
        .and_then(|entry| entry.get("key")?.as_str())
        .map(str::to_owned))
}

pub(crate) fn add_recipient(text: &str, user: &str, anchor: &str, recipient: &str) -> Result<Edit> {
    let doc = parsed(text)?;
    let path = ["users", user, "recovery_recipients", anchor];
    if let Some(old) = table(&doc, &path) {
        if old.get("key").and_then(Item::as_str) == Some(recipient) {
            return Ok(Edit::AlreadyPresent);
        }
        return Err(invalid());
    }
    insert(text, &path, "key", &Value::from(recipient).to_string()).map(Edit::Inserted)
}

pub(crate) fn custody(text: &str, user: &str, profile: &str, name: &str) -> Result<Edit> {
    let doc = parsed(text)?;
    let path = ["profiles", profile, name];
    if let Some(old) = table(&doc, &path) {
        if old.get("held_by").and_then(Item::as_str) == Some(user) {
            return Ok(Edit::AlreadyPresent);
        }
        return Err(invalid());
    }
    insert(text, &path, "held_by", &Value::from(user).to_string()).map(Edit::Inserted)
}

pub(crate) fn add_member(text: &str, group: &str, subject: &str) -> Result<Edit> {
    let doc = parsed(text)?;
    let path = ["groups", group];
    let group = table(&doc, &path).ok_or_else(invalid)?;
    let Some(members) = group.get("members").and_then(Item::as_array) else {
        let value = Value::from(subject);
        return insert(text, &path, "members", &format!("[{value}]")).map(Edit::Inserted);
    };
    if members.iter().any(|value| value.as_str() == Some(subject)) {
        return Ok(Edit::AlreadyPresent);
    }
    let (end, addition) = if let Some(value) = members.iter().last() {
        let span = value.span().ok_or_else(invalid)?;
        (
            span.end,
            format!(", {}", quoted(subject, slice(text, span)?)),
        )
    } else {
        (
            next(members.span().ok_or_else(invalid)?.start)?,
            Value::from(subject).to_string(),
        )
    };
    replace(text, end..end, &addition).map(Edit::Inserted)
}

// Commas inside comments do not separate array elements.
fn comma(gap: &str) -> Option<usize> {
    let mut comment = false;
    for (i, b) in gap.bytes().enumerate() {
        match b {
            b'#' => comment = true,
            b'\n' => comment = false,
            b',' if !comment => return Some(i),
            _ => (),
        }
    }
    None
}

fn remove_separated(
    text: &str,
    span: Range<usize>,
    previous: Option<usize>,
    end: usize,
) -> Result<String> {
    let after = slice(text, span.end..end)?;
    if let Some(start) = previous
        && slice(text, start..span.start)? == ", "
    {
        return replace(text, start..span.end, "");
    }
    if let Some(offset) = comma(after) {
        let pos = span.end.checked_add(offset).ok_or_else(invalid)?;
        let rest = replace(text, pos..next(pos)?, "")?;
        return replace(&rest, span, "");
    }
    if let Some(start) = previous {
        let before = slice(text, start..span.start)?;
        let pos = start
            .checked_add(comma(before).ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        let rest = replace(text, span, "")?;
        return replace(&rest, pos..next(pos)?, "");
    }
    replace(text, span, "")
}

pub(crate) fn remove_member(text: &str, group: &str, subject: &str) -> Result<Removal> {
    let doc = parsed(text)?;
    let group = table(&doc, &["groups", group]).ok_or_else(invalid)?;
    let Some(members) = group.get("members").and_then(Item::as_array) else {
        return Ok(Removal::NotPresent);
    };
    let mut edited = String::new();
    let mut copied = 0;
    let mut previous = 0;
    let mut kept = false;
    for value in members {
        let span = value.span().ok_or_else(invalid)?;
        if value.as_str() != Some(subject) {
            kept = true;
        } else if kept {
            // A retained element to the left owns the separator before this one.
            let gap = slice(text, previous..span.start)?;
            let pos = previous
                .checked_add(comma(gap).ok_or_else(invalid)?)
                .ok_or_else(invalid)?;
            edited.push_str(slice(text, copied..pos)?);
            if gap != ", " {
                edited.push_str(slice(text, next(pos)?..span.start)?);
            }
            copied = span.end;
        } else {
            // Leading removals consume the following separator, if any.
            edited.push_str(slice(text, copied..span.start)?);
            copied = span.end;
            let end = members.span().ok_or_else(invalid)?.end;
            if let Some(offset) = comma(slice(text, copied..end)?) {
                let pos = copied.checked_add(offset).ok_or_else(invalid)?;
                edited.push_str(slice(text, copied..pos)?);
                copied = next(pos)?;
            }
        }
        previous = span.end;
    }
    if copied == 0 {
        return Ok(Removal::NotPresent);
    }
    edited.push_str(slice(text, copied..text.len())?);
    Ok(Removal::Removed(edited))
}

pub(crate) fn rotation(
    text: &str,
    profile: &str,
    key: &str,
    policy: Option<&str>,
) -> Result<Option<String>> {
    let doc = parsed(text)?;
    let path = ["profiles", profile, key];
    let parent = table(&doc, &["profiles", profile]).ok_or_else(invalid)?;
    let declaration = parent.get(key).ok_or_else(invalid)?;
    let entry = declaration.as_table_like().ok_or_else(invalid)?;
    let Some(item) = entry.get("rotation") else {
        let Some(name) = policy else { return Ok(None) };
        let value = Value::from(name).to_string();
        if let Some(inline) = declaration.as_inline_table()
            && !inline.is_dotted()
            && let Some(last) = inline
                .get_values()
                .into_iter()
                .filter_map(|(_, v)| v.span())
                .max_by_key(|s| s.end)
        {
            return replace(text, last.end..last.end, &format!(", rotation = {value}")).map(Some);
        }
        return insert(text, &path, "rotation", &value).map(Some);
    };
    let span = item.span().ok_or_else(invalid)?;
    if let Some(name) = policy {
        if item.as_str() == Some(name) {
            return Ok(None);
        }
        return replace(text, span.clone(), &quoted(name, slice(text, span)?)).map(Some);
    }
    let start = entry
        .key("rotation")
        .and_then(toml_edit::Key::span)
        .ok_or_else(invalid)?
        .start;
    // The dotted assignment itself may be the only declaration of the entry.
    if entry.len() == 1
        && (declaration
            .as_table()
            .is_some_and(toml_edit::Table::is_dotted)
            || declaration
                .as_inline_table()
                .is_some_and(toml_edit::InlineTable::is_dotted))
    {
        let prefix = slice(text, 0..start)?
            .trim_end()
            .strip_suffix('.')
            .ok_or_else(invalid)?
            .trim_end();
        return replace(text, prefix.len()..span.end, " = {}").map(Some);
    }
    let mut container = None;
    let mut at = doc.as_item();
    for name in path {
        at = at.get(name).ok_or_else(invalid)?;
        if let Some(inline) = at.as_inline_table()
            && !inline.is_dotted()
        {
            container = Some(inline);
        }
    }
    if let Some(inline) = container {
        let previous = inline
            .get_values()
            .into_iter()
            .filter_map(|(_, v)| v.span())
            .map(|s| s.end)
            .filter(|end| *end <= start)
            .max();
        let bounds = inline.span().ok_or_else(invalid)?;
        let first = if let Some(end) = previous {
            let offset = comma(slice(text, end..start)?).ok_or_else(invalid)?;
            next(end.checked_add(offset).ok_or_else(invalid)?)?
        } else {
            next(bounds.start)?
        };
        let prefix = slice(text, first..start)?;
        let dotted = prefix.rsplit('\n').next().unwrap_or_default().trim_start();
        let key_start = start.checked_sub(dotted.len()).ok_or_else(invalid)?;
        return remove_separated(text, key_start..span.end, previous, bounds.end).map(Some);
    }
    let before = slice(text, 0..start)?;
    let line = before
        .rfind('\n')
        .map(next)
        .transpose()?
        .unwrap_or_default();
    let after = slice(text, span.end..text.len())?;
    let end = if after.starts_with("\r\n") {
        next(next(span.end)?)?
    } else if after.starts_with('\n') {
        next(span.end)?
    } else {
        span.end
    };
    replace(text, line..end, "").map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_a_dotted_policy_preserves_the_other_inline_fields() -> Result<()> {
        let text = "profiles = { default.KEY.held_by = 'alice', default.KEY.rotation = 'daily', other.KEY.held_by = 'bob' } # retain\r\n";
        let expected = text.replace(", default.KEY.rotation = 'daily'", "");
        assert_eq!(rotation(text, "default", "KEY", None)?, Some(expected));
        Ok(())
    }

    #[test]
    fn a_comma_in_a_comment_does_not_separate_members() -> Result<()> {
        let text = "[groups.ops]\nmembers = ['alice', # work, only\n 'bob' # personal, only\n]\n";
        let Removal::Removed(edited) = remove_member(text, "ops", "bob")? else {
            return Err(invalid());
        };
        assert_eq!(
            edited,
            "[groups.ops]\nmembers = ['alice' # work, only\n  # personal, only\n]\n"
        );
        Ok(())
    }
}
