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
            "--expires" => request.expires = Some(value.clone()),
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
            (*key).clone_into(&mut request.key);
        }
        [user, key] if ws.placements()?.held_by(user).is_some() => {
            (*user).clone_into(&mut request.user);
            (*key).clone_into(&mut request.key);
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

fn source(r: &mut Request) -> Result<(), Refusal> {
    if r.kind.is_some() || r.no_value {
        return Ok(());
    }
    loop {
        match prompt::question("Type in a value you already have (1), have safix make one (2), or just reserve the name (3)? ")?.trim() {
            "1" => return Ok(()),
            "2" => break,
            "3" => { r.no_value = true; return Ok(()); }
            _ => crate::output::errln!("Enter 1, 2 or 3."),
        }
    }
    crate::output::errln!(
        "1. Password\n2. Passphrase (random words)\n3. SSH key for signing in\n4. WireGuard key for a VPN\n5. age key for encrypting files\n6. Other type"
    );
    r.kind = Some(loop {
        match prompt::question("Which one? [1] ")?.trim() {
            "" | "1" => break TypedKind::Password,
            "2" => break TypedKind::Passphrase,
            "3" => break TypedKind::SshPrivateKey,
            "4" => break TypedKind::WireguardPrivateKey,
            "5" => break TypedKind::AgeIdentity,
            "6" => break kind(&prompt::question("Which type, for example hex or uuid? ")?)?,
            _ => crate::output::errln!("Enter a number from 1 to 6."),
        }
    });
    r.check_staging()?;
    Ok(())
}

fn choices<'a>(label: &str, names: impl Iterator<Item = &'a str>) -> bool {
    let mut names = names.peekable();
    if names.peek().is_none() {
        return false;
    }
    crate::output::err!("{label}:");
    for name in names {
        crate::output::err!(" {}", crate::output::inline(name));
    }
    crate::output::errln!();
    true
}

fn summary(ws: &Workspace, r: &Request) {
    use crate::output::inline;
    crate::output::errln!(
        "Add {} for {} in the {} profile.",
        inline(&r.key),
        inline(&r.user),
        inline(ws.profile())
    );
    if let Some(description) = &r.description {
        crate::output::errln!("Purpose: {}.", inline(description));
    }
    if let Some(ty) = r.kind {
        crate::output::errln!("Use the {} generator.", ty.as_str());
        for option in &r.options {
            crate::output::errln!("Use {}.", inline(option));
        }
    }
    if r.no_value {
        crate::output::errln!("Leave the value unset.");
    } else if r.kind.is_none() {
        crate::output::errln!("You will enter the value twice without showing it.");
    }
    if let Some(name) = &r.public {
        crate::output::errln!("Save the public half as {}.", inline(name));
    }
    if let Some(policy) = &r.rotation {
        crate::output::errln!("Follow the {} rotation policy.", inline(policy));
    }
    if let Some(date) = &r.expires {
        crate::output::errln!("Expires on {} at midnight UTC.", inline(date));
    }
    for reader in r.readers.iter().chain(&r.machines) {
        crate::output::errln!("Share it with {}.", inline(reader));
    }
}

fn guided(ws: &mut Workspace, r: &mut Request) -> Result<bool, Refusal> {
    source(r)?;
    choices("People", ws.placements()?.users());
    r.user = match optional("Who holds the secret? (blank for the default user) ")? {
        Some(user) => user,
        None => first_user(ws)?,
    };
    r.key = prompt::question("What is its name (not its value)? ")?;
    if r.description.is_none() {
        r.description = optional("What is it for? (optional) ")?;
    }
    if r.public.is_none() && r.public_role().is_some() {
        let suffix = if r.key.starts_with(|c: char| c.is_ascii_uppercase()) {
            "PUBLIC"
        } else {
            "public"
        };
        let name = format!("{}_{suffix}", r.key);
        r.public = Some(
            optional(&format!(
                "Name the public half [{}]: ",
                crate::output::inline(&name)
            ))?
            .unwrap_or(name),
        );
    }
    if r.rotation.is_none()
        && choices(
            "Rotation policies",
            ws.rotation_policies()?.0.keys().map(String::as_str),
        )
    {
        r.rotation = optional("Which rotation policy? (blank for none) ")?;
    }
    if r.expires.is_none() {
        r.expires = optional("When does it expire? (YYYY-MM-DD, blank for none) ")?;
    }
    let subjects = ws.subjects()?;
    let people = ws.placements()?.users().filter(|name| *name != r.user);
    if choices(
        "Other readers",
        people.chain(
            subjects
                .groups
                .keys()
                .chain(subjects.services.keys())
                .map(String::as_str),
        ),
    ) {
        let line = prompt::question(
            "Who else can read it? (names separated by spaces, blank for nobody) ",
        )?;
        r.readers.extend(line.split_whitespace().map(str::to_owned));
    }
    if choices("Machines", subjects.machines.keys().map(String::as_str)) {
        let line = prompt::question(
            "Which machines need it? (names separated by spaces, blank for none) ",
        )?;
        r.machines
            .extend(line.split_whitespace().map(str::to_owned));
    }
    if !ws.profile_selected()
        && choices(
            "Other profiles",
            ws.contract()?.profiles().filter(|p| *p != ws.profile()),
        )
        && let Some(profile) = optional("Profile (blank for default): ")?
    {
        *ws = workspace()?.with_profile(Some(profile));
    }
    summary(ws, r);
    Ok(prompt::Prompted.confirm("Add this secret? [y/N] ")?)
}
