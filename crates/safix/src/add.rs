use crate::{
    Refusal, Terminal, abort, grammar, hold_terminal, prompt, stream, value_source, workspace,
};
use safix_core::add::{self, Request};
use safix_core::generate::Interaction;
use safix_core::model::TypedKind;
use safix_core::{Error, Workspace};
use std::collections::BTreeSet;
use std::process::ExitCode;

fn usage() -> Refusal {
    Refusal::Usage {
        form: grammar::ADD.form,
    }
}

fn no_argument() -> Refusal {
    Error::DeclarationInvalid {
        file: "safix add".to_owned(),
        table: "arguments".to_owned(),
        rule: "never pass a secret value as an argument: shell history and process listings can reveal it. Pipe it or answer the hidden prompt instead".to_owned(),
    }
    .into()
}

fn first_user(ws: &Workspace) -> Result<String, Refusal> {
    let mut users = ws.placements()?.users();
    match (users.next(), users.next()) {
        (Some(user), None) => Ok(user.to_owned()),
        _ => Ok(ws.default_user()?),
    }
}

fn kind(value: &str) -> Result<TypedKind, Refusal> {
    TypedKind::from_name(value).ok_or_else(|| {
        Error::DeclarationInvalid {
            file: "safix add".to_owned(),
            table: "--type".to_owned(),
            rule: "choose a generator type, such as password, hex or age_identity".to_owned(),
        }
        .into()
    })
}

pub(crate) fn command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let _held = hold_terminal();
    let mut request = Request::default();
    let mut profile = None;
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    let mut args = arguments.iter();
    while let Some(word) = args.next() {
        if !word.starts_with('-') {
            if word.contains('=') || names.len() == 2 {
                return Err(no_argument());
            }
            names.push(word.as_str());
            continue;
        }
        let flag = grammar::ADD_FLAGS
            .iter()
            .find(|f| f.spelling == word)
            .ok_or_else(no_argument)?;
        if !flag.repeatable && !seen.insert(word) {
            return Err(usage());
        }
        if flag.value.is_none() {
            match word.as_str() {
                "--no-value" => request.no_value = true,
                safix_core::staging::ACKNOWLEDGEMENT => request.allow_disk_staging = true,
                _ => return Err(usage()),
            }
            continue;
        }
        let value = args
            .next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(usage)?;
        match word.as_str() {
            "--type" => request.kind = Some(kind(value)?),
            "--option" => request.options.push(value.clone()),
            "--public" => request.public = Some(value.clone()),
            "--description" => request.description = Some(value.clone()),
            "--rotation" => request.rotation = Some(value.clone()),
            "--share-with" => request.readers.push(value.clone()),
            "--machine" => request.machines.push(value.clone()),
            "--profile" => profile = Some(value.clone()),
            _ => return Err(usage()),
        }
    }
    let mut ws = workspace()?.with_profile(profile);
    match names.as_slice() {
        [] if stream::stdin_is_a_terminal() && prompt::terminal_reachable() => {
            request.check_staging()?;
            if !guided(&mut ws, &mut request)? {
                return Ok(ExitCode::FAILURE);
            }
        }
        [] => return Err(usage()),
        [key] => {
            request.user = first_user(&ws)?;
            request.key = (*key).to_owned();
        }
        [user, key] if ws.placements()?.held_by(user).is_some() => {
            request.user = (*user).to_owned();
            request.key = (*key).to_owned();
        }
        _ => return Err(no_argument()),
    }
    let status = add::run(
        &ws,
        &Terminal,
        value_source().as_mut(),
        &mut prompt::Prompted,
        &request,
    )?;
    Ok(abort::exit_code(status))
}

fn optional(prompt: &str) -> Result<Option<String>, Refusal> {
    let line = prompt::question(prompt)?;
    Ok((!line.is_empty()).then_some(line))
}

fn guided(ws: &mut Workspace, r: &mut Request) -> Result<bool, Refusal> {
    r.user = match optional("Who holds the secret? (blank for the default user) ")? {
        Some(user) => user,
        None => first_user(ws)?,
    };
    r.key = prompt::question("What is its name (not its value)? ")?;
    if r.description.is_none() {
        r.description = optional("What is it for? (optional) ")?;
    }
    if r.kind.is_none()
        && let Some(answer) = optional("Generator type, e.g. password (blank to supply a value): ")?
    {
        r.kind = Some(kind(&answer)?);
        r.check_staging()?;
    }
    if r.kind.is_some() {
        while let Some(option) = optional("Generator setting KEY=VALUE (blank to finish): ")? {
            r.options.push(option);
        }
        if r.public.is_none() {
            r.public = optional("Public output name for a key (optional): ")?;
        }
    }
    if r.rotation.is_none() {
        r.rotation = optional("Which rotation policy? (optional) ")?;
    }
    for (question, names) in [
        (
            "Other readers, separated by spaces (optional): ",
            &mut r.readers,
        ),
        (
            "Machines, separated by spaces (optional): ",
            &mut r.machines,
        ),
    ] {
        let line = prompt::question(question)?;
        names.extend(line.split_whitespace().map(str::to_owned));
    }
    if !ws.profile_selected()
        && let Some(profile) = optional("Profile (blank for default): ")?
    {
        *ws = workspace()?.with_profile(Some(profile));
    }
    if !r.no_value {
        r.no_value = prompt::Prompted.confirm("Declare only, without a value? [y/N] ")?;
    }
    let source = r.kind.map_or("supplied", TypedKind::as_str);
    crate::output::errln!(
        "Add {} for {} in {}: {source}, options {:?}, public {:?}, description {:?}, rotation {:?}, readers {:?}, machines {:?}, declare only: {}",
        r.key,
        r.user,
        ws.profile(),
        r.options,
        r.public,
        r.description,
        r.rotation,
        r.readers,
        r.machines,
        r.no_value
    );
    Ok(prompt::Prompted.confirm("Add this secret? [y/N] ")?)
}
