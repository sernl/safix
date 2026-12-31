//! `init` and `import`: from a project with plaintext secrets to one whose
//! values are in custody.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use safix_core::{Error, import, init};

use crate::reporter::Refusal;
use crate::{Terminal, abort, grammar, prompt, stream, workspace};

/// A confirmation `--yes` has already given.
struct Yes;

impl import::Confirm for Yes {
    fn delete(&mut self, _file: &str, _keys: usize) -> safix_core::Result<bool> {
        Ok(true)
    }
}

/// Write `safix.toml` and `.sops.yaml` for a project that declares nothing.
///
/// The global `--entry` and `SAFIX_ENTRY` may name a `safix.toml` to be
/// written; naming a nix file means the project already declares its
/// secrets there.
pub(crate) fn init_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::INIT.form;
    let mut request = init::Request::default();
    let mut rest = arguments;
    let mut kind_named = false;
    while let Some((first, tail)) = rest.split_first() {
        let word = first.as_str();
        rest = tail;
        if word == grammar::HYBRID.spelling || word == grammar::CLASSIC.spelling {
            if kind_named {
                return Err(Refusal::Usage { form: FORM });
            }
            kind_named = true;
            request.classic = word == grammar::CLASSIC.spelling;
            continue;
        }
        if word == grammar::YES.spelling {
            request.assume_yes = true;
            continue;
        }
        let slot = match word {
            _ if word == grammar::FROM.spelling => None,
            _ if word == grammar::USER.spelling => Some(&mut request.user),
            _ if word == grammar::ONE_RECIPIENT.spelling => Some(&mut request.recipient),
            _ if word == grammar::PROJECT.spelling => Some(&mut request.project),
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => return Err(Refusal::Usage { form: FORM }),
        };
        let Some((value, after)) = tail.split_first() else {
            return Err(Refusal::OptionNeedsValue {
                option: first.clone(),
            });
        };
        rest = after;
        match slot {
            Some(slot) => *slot = Some(value.clone()),
            None => request.from = Some(PathBuf::from(value)),
        }
    }

    if let Some(entry) = crate::NIX.get().and_then(|nix| nix.entry())
        && entry.file_name() != Some(safix_core::declaration_file::FILE_NAME.as_ref())
    {
        return Err(Error::InitDeclarationsExist {
            file: entry.display().to_string(),
        }
        .into());
    }
    init::run(&Terminal, &mut prompt::Prompted, &request)?;
    Ok(ExitCode::SUCCESS)
}

/// Bring every key of a dotenv or JSON source into custody, one commit per
/// entry, and optionally remove the source once each is verified.
pub(crate) fn import_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::IMPORT.form;
    let mut only = Vec::new();
    let mut format = None;
    let mut declare = false;
    let mut delete = false;
    let mut assume_yes = false;
    let mut positional: Vec<String> = Vec::new();
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        let word = first.as_str();
        rest = tail;
        match word {
            "-" => positional.push(first.clone()),
            _ if word == grammar::SOURCE_ONLY.spelling => {
                let Some((key, after)) = tail.split_first() else {
                    return Err(Refusal::OptionNeedsValue {
                        option: first.clone(),
                    });
                };
                only.push(key.clone());
                rest = after;
            }
            _ if word == grammar::SOURCE_FORMAT.spelling => {
                let Some((name, after)) = tail.split_first() else {
                    return Err(Refusal::OptionNeedsValue {
                        option: first.clone(),
                    });
                };
                format = Some(import::Format::named(name).ok_or(Refusal::Usage { form: FORM })?);
                rest = after;
            }
            _ if word == grammar::DECLARE.spelling => declare = true,
            _ if word == grammar::DELETE_SOURCE.spelling => delete = true,
            _ if word == grammar::YES.spelling => assume_yes = true,
            "--" => {
                positional.extend(tail.iter().cloned());
                rest = &[];
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => positional.push(first.clone()),
        }
    }
    let (user, argument) = match positional.as_slice() {
        [argument] => (None, argument),
        [user, argument] => (Some(user.clone()), argument),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    if delete && argument == "-" {
        return Err(Error::ImportDeleteFromStream.into());
    }

    let mut workspace = workspace()?;
    let user = match user {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    workspace.prepare_import()?;
    let source = import::open(argument, format)?;
    if declare && let Some(fresh) = import::declare(&workspace, &Terminal, &user, &source, &only)? {
        workspace = fresh;
    }
    let mut plan = import::plan(&workspace, &user, source, &only)?;
    crate::output::err!("{}", plan.describe());
    if let Some(path) = plan.source.path.as_deref()
        && let Some(disclosure) = disclosure(&workspace, path, &user, &plan.entries())
    {
        crate::output::err!("{disclosure}");
    }
    let status = import::write(&workspace, &Terminal, &mut plan)?;
    crate::output::err!("{}", plan.summary());
    if status != 0 {
        return Ok(abort::exit_code(status));
    }
    if delete {
        let mut yes = Yes;
        let mut asked = prompt::Prompted;
        let confirm: Option<&mut dyn import::Confirm> = if assume_yes {
            Some(&mut yes)
        } else if stream::stdin_is_a_terminal() {
            Some(&mut asked)
        } else {
            None
        };
        import::delete_source(&workspace, &Terminal, &plan, confirm)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn disclosure(
    workspace: &safix_core::Workspace,
    path: &Path,
    user: &str,
    entries: &[String],
) -> Option<String> {
    import::disclosure(workspace.root(), workspace.git(), path, user, entries)
}
