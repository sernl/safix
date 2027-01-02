//! Edit literal flake.safix bindings. Re-evaluate the result before publication.

use crate::declaration::bindings;

use super::{Request, refuse, write};
use crate::{Progress, Result, Workspace, delegation, merge::Repo};
use bindings::Binding;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Default)]
struct Changes {
    edits: BTreeMap<String, Vec<(Range<usize>, String)>>,
    transfers: Vec<(Vec<String>, String)>,
    locations: BTreeMap<Vec<String>, (String, usize)>,
    manual: BTreeSet<String>,
}

impl Changes {
    fn replace(&mut self, file: &str, range: Range<usize>, text: String) {
        self.edits
            .entry(file.to_owned())
            .or_default()
            .push((range, text));
    }

    fn inspect(
        &mut self,
        ws: &Workspace,
        request: &Request<'_>,
        progress: &dyn Progress,
        file: &str,
        binding: &Binding<'_>,
    ) -> Result<()> {
        let name = request.name;
        let path = binding.path.as_slice();
        let place = format!("{file}: {}", path.join("."));
        let report = || progress.write(&format!("  {place}\n"));
        match path {
            ["users" | "machines" | "services" | "groups" | "organizations" | "signing"]
            | ["groups" | "organizations" | "machines" | "services", _]
            | ["signing", "signers"]
            | ["users", _, "sharedWith"]
                if binding.close.is_none() =>
            {
                self.manual.insert(place);
            }
            ["users", person, rest @ ..] if *person == name => {
                report();
                if binding.parent < 2 {
                    self.replace(file, binding.span.clone(), String::new());
                }
                match rest {
                    ["private" | "carries", _] | ["sharedWith", _, _] => {
                        if !request.discard {
                            let next = request.owner()?;
                            if !matches!(rest, ["sharedWith", reader, _] if *reader == next) {
                                self.transfers.push((
                                    rest.iter().map(ToString::to_string).collect(),
                                    binding.value.to_owned(),
                                ));
                            }
                        }
                    }
                    ["private" | "carries" | "sharedWith"] | ["sharedWith", _] | []
                        if binding.close.is_none() =>
                    {
                        self.manual.insert(place);
                    }
                    ["private" | "carries", _, _, ..] if binding.parent < 4 => {
                        self.manual.insert(place);
                    }
                    ["sharedWith", _, _, _, ..] if binding.parent < 5 => {
                        self.manual.insert(place);
                    }
                    _ => (),
                }
            }
            ["users", _, "sharedWith", reader, ..] if *reader == name && binding.parent < 4 => {
                report();
                self.replace(file, binding.span.clone(), String::new());
            }
            ["users", person, rest @ ..] if request.successor == Some(*person) => {
                if let Some(position) = binding.close {
                    self.locations.insert(
                        rest.iter().map(ToString::to_string).collect(),
                        (file.to_owned(), position),
                    );
                }
            }
            ["signing", "signers", signer, ..] if *signer == name && binding.parent < 3 => {
                report();
                self.replace(file, binding.span.clone(), String::new());
            }
            ["machines" | "services", _, "owner"] => {
                if binding.value == format!("\"{name}\"") {
                    report();
                    self.replace(
                        file,
                        binding.value_span(),
                        format!("\"{}\"", request.owner()?),
                    );
                } else if !binding.literal() {
                    self.manual.insert(place);
                }
            }
            ["groups", _, "members"] | ["organizations", _, "managers"] => {
                let Some(mut members) = binding.list() else {
                    self.manual.insert(place);
                    return Ok(());
                };
                if members.contains(&name) {
                    report();
                    if let ["groups", group, _] = path {
                        delegation::over_group(ws, group)?.announce(progress);
                    }
                    members.retain(|m| *m != name);
                    if members.is_empty() && matches!(path, ["organizations", ..]) {
                        members.push(request.owner()?);
                    }
                    let mut values = String::from("[");
                    for member in members {
                        use std::fmt::Write as _;
                        let _ = write!(values, " \"{member}\"");
                    }
                    values.push_str(" ]");
                    self.replace(file, binding.value_span(), values);
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn apply(mut self, next: &Workspace) -> Result<()> {
        if self.edits.is_empty() || !self.manual.is_empty() {
            return Err(refuse(format!(
                "Edit computed declarations by hand: {}",
                self.manual.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        for (path, value) in std::mem::take(&mut self.transfers) {
            if path.first().is_some_and(|kind| kind == "carries")
                && self.locations.contains_key(&path)
            {
                continue;
            }
            let (prefix, (file, position)) = self
                .locations
                .iter()
                .filter(|(key, _)| path.starts_with(key))
                .max_by_key(|(key, _)| key.len())
                .ok_or_else(|| refuse("Declare the successor with a literal users table."))?;
            let suffix = path
                .get(prefix.len()..)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| refuse("Successor already holds this entry."))?;
            let key = suffix
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(".");
            self.replace(
                &file.clone(),
                *position..*position,
                format!("\n    {key} = {value};\n  "),
            );
        }
        for (file, mut replacements) in self.edits {
            let mut text = next
                .read_relative(&file)?
                .ok_or_else(|| refuse("Missing Nix declaration."))?;
            replacements.sort_by_key(|(span, _)| span.start);
            for (span, replacement) in replacements.into_iter().rev() {
                text.replace_range(span, &replacement);
            }
            let path = next.absolute(&file)?;
            write(&path, text.as_bytes())?;
            if !next.nix().parses(&path) {
                return Err(refuse(format!(
                    "Edit {file} by hand; the proposed declaration does not parse."
                )));
            }
        }
        Ok(())
    }
}

pub(super) fn edit(
    ws: &Workspace,
    next: &Workspace,
    request: &Request<'_>,
    progress: &dyn Progress,
) -> Result<()> {
    let repo = Repo {
        root: ws.root(),
        git: ws.git(),
    };
    let paths = repo.text(&["ls-files", "-z"])?;
    let mut changes = Changes::default();
    for file in paths.split_terminator('\0').filter(|f| {
        std::path::Path::new(f)
            .extension()
            .is_some_and(|ext| ext == "nix")
    }) {
        let Some(text) = ws.read_relative(file)? else {
            continue;
        };
        if !text.contains("safix") {
            continue;
        }
        match bindings::parse(&text) {
            Some(items) => {
                for item in items {
                    changes.inspect(ws, request, progress, file, &item)?;
                }
            }
            None if text.contains(request.name) => {
                changes.manual.insert(file.to_owned());
            }
            None => (),
        }
    }
    changes.apply(next)
}
