//! A conservative reader for literal attribute paths, sets and lists only.

use std::ops::Range;

pub(crate) struct Binding<'a> {
    pub path: Vec<&'a str>,
    pub parent: usize,
    pub span: Range<usize>,
    pub value: &'a str,
    pub close: Option<usize>,
    start: usize,
}

fn quoted(token: &str) -> Option<&str> {
    token
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|s| !s.contains(['"', '$', '\\']))
}

impl Binding<'_> {
    pub fn value_span(&self) -> Range<usize> {
        self.start..self.start.saturating_add(self.value.len())
    }

    pub fn literal(&self) -> bool {
        quoted(self.value).is_some()
    }

    pub fn list(&self) -> Option<Vec<&str>> {
        self.value
            .strip_prefix('[')?
            .strip_suffix(']')?
            .split_whitespace()
            .map(quoted)
            .collect()
    }
}

struct Token<'a> {
    text: &'a str,
    start: usize,
}

impl Token<'_> {
    fn end(&self) -> usize {
        self.start.saturating_add(self.text.len())
    }
}

pub(super) fn quoted_present(text: &str, value: &str) -> bool {
    tokens(text).is_some_and(|items| items.iter().any(|token| quoted(token.text) == Some(value)))
}

fn tokens(text: &str) -> Option<Vec<Token<'_>>> {
    let pattern = regex_lite::Regex::new(
        r#"(?s)\s+|#[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|''.*?''|[a-zA-Z_][\w'-]*|."#,
    )
    .ok()?;
    let mut result = Vec::new();
    for token in pattern.find_iter(text) {
        let item = token.as_str();
        if item.trim().is_empty() || item.starts_with('#') || item.starts_with("/*") {
            continue;
        }
        if item == "\"" || item == "'" || item.contains("${") {
            return None;
        }
        result.push(Token {
            text: item,
            start: token.start(),
        });
    }
    Some(result)
}

fn binding_end(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(start) {
        match t.text {
            "{" | "[" | "(" => depth = depth.checked_add(1)?,
            "}" | "]" | ")" => depth = depth.checked_sub(1)?,
            ";" if depth == 0 => return Some(i),
            "let" if depth == 0 => return None,
            _ => (),
        }
    }
    None
}

struct Reader<'a> {
    text: &'a str,
    tokens: Vec<Token<'a>>,
    bindings: Vec<Binding<'a>>,
}

impl<'a> Reader<'a> {
    fn token(&self, pos: usize) -> Option<&'a str> {
        self.tokens.get(pos).map(|t| t.text)
    }

    fn binding(&mut self, start: usize, prefix: &[&'a str]) -> Option<usize> {
        let mut path = prefix.to_vec();
        let mut cursor = start;
        loop {
            let token = self.token(cursor)?;
            let name = quoted(token).or_else(|| {
                token
                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                    .then_some(token)
            })?;
            path.push(name);
            if path.len() > 48 {
                return None;
            }
            cursor = cursor.checked_add(1)?;
            match self.token(cursor)? {
                "=" => break,
                "." => cursor = cursor.checked_add(1)?,
                _ => return None,
            }
        }
        let first = cursor.checked_add(1)?;
        let end = binding_end(&self.tokens, first)?;
        let last = end.checked_sub(1)?;
        let value_start = self.tokens.get(first)?.start;
        let value = self.text.get(value_start..self.tokens.get(last)?.end())?;
        let close = if self.token(first)? == "{" && self.token(last)? == "}" {
            let mut child = first.checked_add(1)?;
            while child < last {
                child = self.binding(child, &path)?;
            }
            if child != last {
                return None;
            }
            Some(self.tokens.get(last)?.start)
        } else {
            None
        };
        let path = path.strip_prefix(&["flake", "safix"])?;
        self.bindings.push(Binding {
            path: path.to_vec(),
            parent: prefix.len().saturating_sub(2),
            span: self.tokens.get(start)?.start..self.tokens.get(end)?.end(),
            value,
            start: value_start,
            close,
        });
        end.checked_add(1)
    }
}

pub(crate) fn parse(text: &str) -> Option<Vec<Binding<'_>>> {
    let mut reader = Reader {
        text,
        tokens: tokens(text)?,
        bindings: Vec::new(),
    };
    let mut pos = 0;
    while pos < reader.tokens.len() {
        if reader.token(pos) == Some("flake")
            && reader.token(pos.checked_add(1)?) == Some(".")
            && reader.token(pos.checked_add(2)?) == Some("safix")
        {
            pos = reader.binding(pos, &[])?;
        } else {
            pos = pos.checked_add(1)?;
        }
    }
    Some(reader.bindings)
}

pub(super) fn insertion(text: &str) -> Option<(usize, &str, &'static str)> {
    let tokens = tokens(text)?;
    for (i, token) in tokens.iter().enumerate() {
        if token.text != "flake" {
            continue;
        }
        let tail = tokens.get(i.checked_add(1)?..)?;
        let (anchor, prefix) = match tail {
            [dot, name, next, ..]
                if dot.text == "." && name.text == "safix" && next.text == "." =>
            {
                (token, "flake.safix.")
            }
            [dot, name, eq, open, ..]
                if dot.text == "."
                    && name.text == "safix"
                    && eq.text == "="
                    && open.text == "{" =>
            {
                (token, "  ")
            }
            [eq, open, name, assign, set, ..]
                if eq.text == "="
                    && open.text == "{"
                    && name.text == "safix"
                    && assign.text == "="
                    && set.text == "{" =>
            {
                (name, "  ")
            }
            _ => continue,
        };
        let line = text
            .get(..anchor.start)?
            .rsplit_once('\n')
            .map_or(0, |(before, _)| before.len().saturating_add(1));
        let indent = text.get(line..anchor.start)?;
        if !indent.trim().is_empty() {
            continue;
        }
        if prefix == "flake.safix." {
            return Some((line, indent, prefix));
        }
        let (field, _) = text.get(anchor.start..)?.split_once('\n')?;
        if matches!(field.trim(), "flake.safix = {" | "safix = {") {
            return Some((
                anchor.start.checked_add(field.len())?.checked_add(1)?,
                indent,
                prefix,
            ));
        }
    }
    None
}
