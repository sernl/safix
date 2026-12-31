//! Only the operator can choose between competing edits.

use std::io::{self, IsTerminal as _};
use std::process::ExitCode;

use safix_core::merge::{self, Choices, Conflict, Side};

use crate::{Refusal, grammar, output};

fn ask(conflict: &Conflict<'_>) -> Option<Side> {
    let input = io::stdin();
    if !input.is_terminal() || !io::stderr().is_terminal() {
        return None;
    }
    // One name to a line, and none able to start a line of its own.
    for name in conflict.names {
        output::errln!("{}", output::inline(name));
    }
    output::errln!("  ours (2): {}", output::inline(&conflict.ours));
    output::errln!("  theirs (3): {}", output::inline(&conflict.theirs));
    loop {
        output::err!("Keep [o]urs or [t]heirs, [s]how or [q]uit? ");
        let mut answer = String::new();
        input.read_line(&mut answer).ok()?;
        match answer.trim() {
            "ours" | "o" => return Some(Side::Ours),
            "theirs" | "t" => return Some(Side::Theirs),
            "show" | "s" => {
                for (name, side) in [("ours", Side::Ours), ("theirs", Side::Theirs)] {
                    output::err!("{name}: ");
                    conflict.reveal(side, &mut output::Stderr).ok()?;
                    output::errln!();
                }
            }
            "" | "quit" | "q" => return None,
            _ => (),
        }
    }
}

fn confirm_recipients() -> bool {
    let input = io::stdin();
    if !input.is_terminal() || !io::stderr().is_terminal() {
        return false;
    }
    output::err!("Grant the listed new recipients access? [y/N] ");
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
    if setup {
        let workspace = crate::workspace()?;
        merge::setup(&workspace)?;
        output::err!(
            "Installed this clone's driver. Signed conflicts still need safix merge. In {}, review the attributes with git add .gitattributes && git diff --cached -- .gitattributes.\n",
            workspace.vault_root().display()
        );
    } else {
        let (root, next) = merge::run(
            crate::NIX.get().cloned().unwrap_or_default(),
            &mut crate::prompt::Prompted,
            &choices,
            &crate::Terminal,
            ask,
            || accept || crate::ACCEPT_RECIPIENTS.get().is_some() || confirm_recipients(),
        )?;
        output::err!("Review staged files in {}. Next: {next}\n", root.display());
    }
    Ok(ExitCode::SUCCESS)
}
