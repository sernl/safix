//! Only the operator can choose between competing edits.

use std::io::{self, IsTerminal as _, Write as _};
use std::process::ExitCode;

use safix_core::merge::{self, Choices, Conflict, Side};

use crate::{Refusal, grammar, output};

fn ask(conflict: &Conflict<'_>) -> Option<Side> {
    let input = io::stdin();
    let mut terminal = io::stderr().lock();
    if !input.is_terminal() || !terminal.is_terminal() {
        return None;
    }
    writeln!(
        terminal,
        "{}\n  ours (2): {}\n  theirs (3): {}",
        conflict.names.join(", "),
        conflict.ours,
        conflict.theirs
    )
    .ok()?;
    loop {
        write!(terminal, "Keep [o]urs or [t]heirs, [s]how or [q]uit? ").ok()?;
        terminal.flush().ok()?;
        let mut answer = String::new();
        input.read_line(&mut answer).ok()?;
        match answer.trim() {
            "ours" | "o" => return Some(Side::Ours),
            "theirs" | "t" => return Some(Side::Theirs),
            "show" | "s" => {
                for (name, side) in [("ours", Side::Ours), ("theirs", Side::Theirs)] {
                    write!(terminal, "{name}: ").ok()?;
                    conflict.reveal(side, &mut terminal).ok()?;
                    writeln!(terminal).ok()?;
                }
            }
            "" | "quit" | "q" => return None,
            _ => (),
        }
    }
}

fn confirm_recipients() -> bool {
    let input = io::stdin();
    let mut terminal = io::stderr().lock();
    if !input.is_terminal()
        || !terminal.is_terminal()
        || write!(terminal, "Grant the listed new recipients access? [y/N] ").is_err()
        || terminal.flush().is_err()
    {
        return false;
    }
    let mut answer = String::new();
    input.read_line(&mut answer).is_ok() && matches!(answer.trim(), "yes" | "y")
}

pub(super) fn command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let usage = || Refusal::Usage {
        form: grammar::MERGE.form,
    };
    let setup = arguments == [grammar::SETUP.spelling];
    let mut choices = Choices::default();
    let mut accept = false;
    if !setup {
        let mut args = arguments.iter();
        while let Some(arg) = args.next() {
            let side = match arg.as_str() {
                flag if flag == grammar::OURS.spelling => Side::Ours,
                flag if flag == grammar::THEIRS.spelling => Side::Theirs,
                flag if flag == grammar::ACCEPT_RECIPIENTS.spelling && !accept => {
                    accept = true;
                    continue;
                }
                flag if flag == grammar::OURS_ALL.spelling
                    || flag == grammar::THEIRS_ALL.spelling =>
                {
                    if choices.all.is_some() || !choices.entries.is_empty() {
                        return Err(usage());
                    }
                    choices.all = Some(if flag == grammar::OURS_ALL.spelling {
                        Side::Ours
                    } else {
                        Side::Theirs
                    });
                    continue;
                }
                _ => return Err(usage()),
            };
            if choices.all.is_some() {
                return Err(usage());
            }
            let entry = args
                .next()
                .filter(|s| !s.starts_with('-'))
                .ok_or_else(usage)?;
            if choices
                .entries
                .insert(entry.clone(), side)
                .is_some_and(|old| old != side)
            {
                return Err(safix_core::Error::Merge {
                    reason: format!("Choose only one side for {entry}."),
                }
                .into());
            }
        }
    }
    merge::preflight(&crate::NIX.get().cloned().unwrap_or_default())?;
    let workspace = crate::workspace().map_err(|_| safix_core::Error::Merge {
        reason: "Cannot evaluate declarations. Resolve safix.toml or Nix declarations first."
            .into(),
    })?;
    if setup {
        merge::setup(&workspace)?;
        output::err!(
            "Installed this clone's driver. Review .gitattributes in {}.\n",
            workspace.vault_root().display()
        );
    } else {
        let next = merge::run(&workspace, &choices, &crate::Terminal, ask, || {
            accept || confirm_recipients()
        })?;
        output::err!(
            "Review staged files in {}. Next: {next}\n",
            workspace.vault_root().display()
        );
    }
    Ok(ExitCode::SUCCESS)
}
