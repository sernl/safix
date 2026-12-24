//! `safix credential`: a tool's credential helper protocol, answered from the
//! entries a selection delivers.
//!
//! `aws` prints what `credential_process` reads; `terraform` is the
//! credentials helper Terraform runs as `terraform-credentials-safix`; `cargo`
//! serves Cargo's credential provider protocol on standard input and output,
//! and `safix --cargo-plugin`, which is how Cargo starts a provider, is the
//! same command with its words taken from the request. Each reads the entry its
//! tool asked for by the environment variable the tool itself would read, so
//! one declaration also serves `safix run -- <tool>`, and each decrypts that
//! entry alone, after recording the access. None stores or removes anything.

use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::process::ExitCode;

use safix_core::Error;
use safix_core::access;
use safix_core::deliver::{self, Delivery, Files, Selection, credential};
use zeroize::Zeroizing;

use crate::delivery::{Chosen, record, selection_flag, value_of};
use crate::grammar;
use crate::reporter::Refusal;

/// The name Terraform starts a credentials helper called `safix` by.
pub(crate) const TERRAFORM_HELPER: &str = "terraform-credentials-safix";

/// The argument Cargo starts every credential provider with.
pub(crate) const CARGO_PLUGIN: &str = "--cargo-plugin";

/// The longest request line Cargo is read for.
const REQUEST_LIMIT: u64 = 1 << 20;

/// The words every protocol takes: a selection, a repository, a reason and a
/// user.
struct Words {
    chosen: Chosen,
    reason: Option<String>,
    repository: Option<String>,
    /// The positionals after the user, which only `terraform` takes.
    rest: Vec<String>,
}

/// Read the shared words; `positionals` says how many words after them the
/// protocol takes, which leaves no room for a user.
fn words(arguments: &[String], positionals: usize) -> Result<Words, Refusal> {
    const FORM: &str = grammar::CREDENTIAL.form;
    let mut words = Words {
        chosen: Chosen {
            selection: None,
            user: None,
        },
        reason: None,
        repository: None,
        rest: Vec::new(),
    };
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        rest = tail;
        match first.as_str() {
            word if selection_flag(word, &mut rest, &mut words.chosen, FORM)? => {}
            word if word == grammar::REASON.spelling => {
                words.reason = Some(value_of(&mut rest, FORM)?.clone());
            }
            word if word == grammar::REPOSITORY.spelling => {
                words.repository = Some(value_of(&mut rest, FORM)?.clone());
            }
            flag if flag.starts_with('-') => return Err(Refusal::Usage { form: FORM }),
            word if positionals > 0 => {
                if words.rest.len() == positionals {
                    return Err(Refusal::Usage { form: FORM });
                }
                words.rest.push(word.to_owned());
            }
            user if words.chosen.user.is_none() => words.chosen.user = Some(user.to_owned()),
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    }
    if words.rest.len() != positionals {
        return Err(Refusal::Usage { form: FORM });
    }
    Ok(words)
}

/// Decrypt, from the entries the selection names, the ones delivered under a
/// variable `wanted` accepts, after recording the access; `None` when the
/// selection names none.
fn deliver(
    words: &mut Words,
    protocol: &'static str,
    wanted: impl Fn(&str) -> bool,
) -> Result<Option<Delivery>, Refusal> {
    let selection = words.chosen.selection("credential")?;
    if let Some(repository) = &words.repository {
        std::env::set_current_dir(repository).map_err(|cause| Error::FileUnreadable {
            path: repository.clone(),
            cause,
        })?;
    }
    let workspace = crate::workspace()?;
    let user = match words.chosen.user.take() {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    let entries: Vec<String> = deliver::selected_variables(&workspace, &user, &selection)?
        .into_iter()
        .filter(|(_, variable)| wanted(variable))
        .map(|(entry, _)| entry)
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    let plan = deliver::plan(&workspace, &user, &Selection::Only(entries))?;
    record(
        &workspace,
        access::Verb::Credential,
        words.reason.take(),
        &user,
        &plan,
        Some(protocol),
    )?;
    Ok(Some(plan.decrypt(Files::Refused)?))
}

/// Refuse a standard output that is a terminal, before anything is read.
fn not_a_terminal(protocol: &'static str) -> Result<(), Refusal> {
    if std::io::stdout().is_terminal() {
        return Err(Error::CredentialToTerminal { protocol }.into());
    }
    Ok(())
}

/// Write one answer to standard output.
fn answer(text: &[u8]) -> Result<(), Refusal> {
    let mut out = std::io::stdout().lock();
    out.write_all(text)
        .and_then(|()| out.flush())
        .map_err(|cause| {
            Error::FileUnwritable {
                path: "standard output".to_owned(),
                cause,
            }
            .into()
        })
}

/// `safix credential <aws|cargo|terraform> …`.
pub(crate) fn command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::CREDENTIAL.form;
    let Some((protocol, rest)) = arguments.split_first() else {
        return Err(Refusal::Usage { form: FORM });
    };
    match protocol.as_str() {
        "aws" => aws(rest),
        "cargo" => {
            words(rest, 0)?;
            not_a_terminal("cargo")?;
            cargo(Some(rest))
        }
        "terraform" => terraform(rest),
        _ => Err(Refusal::Usage { form: FORM }),
    }
}

/// `credential_process`: the key pair, and the session token when one is
/// delivered, as one JSON document.
fn aws(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut words = words(arguments, 0)?;
    not_a_terminal("aws")?;
    let wanted = [
        credential::AWS_ACCESS_KEY_ID,
        credential::AWS_SECRET_ACCESS_KEY,
        credential::AWS_SESSION_TOKEN,
    ];
    let delivery = deliver(&mut words, "aws", |variable| wanted.contains(&variable))?.ok_or(
        Error::CredentialVariableMissing {
            protocol: "aws",
            variables: vec![
                credential::AWS_ACCESS_KEY_ID.to_owned(),
                credential::AWS_SECRET_ACCESS_KEY.to_owned(),
            ],
        },
    )?;
    answer(&credential::aws(&delivery)?)?;
    Ok(ExitCode::SUCCESS)
}

/// Terraform's helper: `get <host>` answers the host's token or `{}`, and
/// `store` and `forget` are refused, `store` after its input is read through
/// as the protocol asks.
fn terraform(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut words = words(arguments, 2)?;
    let (operation, host) = match words.rest.as_slice() {
        [operation, host] => (operation.clone(), host.clone()),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::CREDENTIAL.form,
            });
        }
    };
    match operation.as_str() {
        "get" => {}
        "store" => {
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            return Err(Error::CredentialWriteRefused {
                protocol: "terraform",
                operation: "store",
            }
            .into());
        }
        "forget" => {
            return Err(Error::CredentialWriteRefused {
                protocol: "terraform",
                operation: "forget",
            }
            .into());
        }
        _ => {
            return Err(Refusal::Usage {
                form: grammar::CREDENTIAL.form,
            });
        }
    }
    not_a_terminal("terraform")?;
    let Some(variable) = credential::terraform_variable(&host) else {
        answer(b"{}\n")?;
        return Ok(ExitCode::SUCCESS);
    };
    let text = match deliver(&mut words, "terraform", |named| named == variable)? {
        Some(delivery) => credential::terraform_get(&delivery, &variable)?,
        None => Zeroizing::new(b"{}\n".to_vec()),
    };
    answer(&text)?;
    Ok(ExitCode::SUCCESS)
}

/// `safix --cargo-plugin`: the provider Cargo starts, whose words arrive in
/// the request.
pub(crate) fn cargo_plugin() -> ExitCode {
    if std::io::stdout().is_terminal() {
        crate::reporter::report(&Error::CredentialToTerminal { protocol: "cargo" }.into());
        return ExitCode::from(1);
    }
    match cargo(None) {
        Ok(code) => code,
        Err(refusal) => {
            crate::reporter::report(&refusal);
            ExitCode::from(1)
        }
    }
}

/// One request Cargo sends, as far as safix reads it.
#[derive(serde::Deserialize)]
struct Request {
    v: u32,
    kind: String,
    registry: Registry,
    #[serde(default)]
    args: Vec<String>,
}

/// The registry a request names.
#[derive(serde::Deserialize)]
struct Registry {
    #[serde(rename = "index-url")]
    index_url: String,
    name: Option<String>,
}

/// Cargo's `other` failure, carrying a refusal's code and message, neither of
/// which holds a value.
fn cargo_failure(refusal: &Refusal) -> Zeroizing<Vec<u8>> {
    let code = miette::Diagnostic::code(refusal)
        .map(|code| code.to_string())
        .unwrap_or_default();
    let message = format!("{code}: {refusal}");
    let mut text = serde_json::to_vec(&serde_json::json!({
        "Err": { "kind": "other", "message": message }
    }))
    .unwrap_or_else(|_| b"{\"Err\":{\"kind\":\"other\"}}".to_vec());
    text.push(b'\n');
    Zeroizing::new(text)
}

/// Serve Cargo's protocol: the hello, then one answer per request until Cargo
/// closes standard input. `argued` holds the words given on the command line;
/// without them, each request's `args` are the words.
fn cargo(argued: Option<&[String]>) -> Result<ExitCode, Refusal> {
    answer(b"{\"v\":[1]}\n")?;
    let mut input = std::io::stdin().lock();
    loop {
        // Sized for any request Cargo sends but a login carrying a long
        // token, so the line holding it is not reallocated and left behind.
        let mut line = Zeroizing::new(Vec::with_capacity(1 << 16));
        let read = (&mut input)
            .take(REQUEST_LIMIT)
            .read_until(b'\n', &mut line)
            .map_err(|cause| Error::FileUnreadable {
                path: "standard input".to_owned(),
                cause,
            })?;
        if read == 0 {
            return Ok(ExitCode::SUCCESS);
        }
        let text: Zeroizing<Vec<u8>> = match serde_json::from_slice::<Request>(&line) {
            Err(_) => cargo_failure(&Refusal::Usage {
                form: grammar::CREDENTIAL.form,
            }),
            Ok(request) if request.v != 1 => {
                Zeroizing::new(credential::CARGO_NOT_SUPPORTED.to_vec())
            }
            Ok(request) if request.kind == "get" => {
                let words = match argued {
                    Some(words) => Ok(words),
                    None => crate::apply_globals(&request.args),
                };
                match words.and_then(|words| cargo_get(&request, words)) {
                    Ok(text) => text,
                    Err(refusal) => cargo_failure(&refusal),
                }
            }
            Ok(_) => Zeroizing::new(credential::CARGO_NOT_SUPPORTED.to_vec()),
        };
        answer(&text)?;
    }
}

/// One `get`: the token delivered under the variable Cargo reads for the
/// registry, or `not-found`.
fn cargo_get(request: &Request, arguments: &[String]) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut words = words(arguments, 0)?;
    let Some(variable) = credential::cargo_variable(
        &request.registry.index_url,
        request.registry.name.as_deref(),
    ) else {
        return Ok(Zeroizing::new(credential::CARGO_NOT_FOUND.to_vec()));
    };
    Ok(
        match deliver(&mut words, "cargo", |named| named == variable)? {
            Some(delivery) => credential::cargo_get(&delivery, &variable)?,
            None => Zeroizing::new(credential::CARGO_NOT_FOUND.to_vec()),
        },
    )
}
