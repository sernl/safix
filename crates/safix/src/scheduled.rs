//! Public outcomes for unattended rotations, independent of human diagnostics.
use crate::{ExitCode, Refusal, Terminal, abort, discover, generate, prompt};
use safix_core::{Error, notify, rotate};
use serde_json::{Value, json};

pub(super) fn parse(json: &str) -> Result<Vec<String>, Refusal> {
    let argv: Vec<String> = serde_json::from_str(json).map_err(|_| Error::InvalidNotification)?;
    notify::validate(&argv)?;
    Ok(argv)
}

pub(super) fn due(
    only: Option<&str>,
    options: generate::Options,
    command: Option<&[String]>,
    deploy: bool,
    push: bool,
) -> Result<ExitCode, Refusal> {
    let mut entries = Vec::new();
    let result = run(only, options, command.map(|_| &mut entries), deploy, push);
    let failed = !matches!(result, Ok(0));
    if let Some(argv) = command
        && (failed || !entries.is_empty())
    {
        let report = json!({
            "version": 1,
            "state": if failed { "failed" } else { "manual" },
            "entries": entries,
            "next": if !failed { "safix list" } else if deploy { "safix rotate --due --deploy" } else { "safix rotate --due" },
        });
        if !notify::send(argv, &report) {
            crate::output::err!(
                "safix: rotation notification failed; check the configured command.\n"
            );
        }
    }
    result.map(abort::exit_code)
}

fn run(
    only: Option<&str>,
    options: generate::Options,
    mut entries: Option<&mut Vec<Value>>,
    deploy: bool,
    push: bool,
) -> Result<i32, Refusal> {
    let workspace = discover(true)?;
    if let Some(out) = entries.as_deref_mut() {
        for item in rotate::due(&workspace, only)? {
            out.push(json!({"user":item.user,"name":item.name,"state":"due"}));
        }
    }
    let mut rebuilds = None;
    let status = if deploy {
        use safix_core::service_rotation::rollout;
        rebuilds = Some(rollout::due(
            &workspace,
            &Terminal,
            &mut prompt::Prompted,
            only,
            options,
        )?);
        if push {
            rollout::push(&workspace)?;
        }
        0
    } else {
        rotate::all(&workspace, &Terminal, &mut prompt::Prompted, only, options)?
    };
    if status == 0
        && let Some(out) = entries
    {
        out.clear();
        for machine in rebuilds.into_iter().flatten() {
            out.push(json!({"machine": machine, "state": "waitingForRebuild", "next": "Rebuild with your usual tool, then repeat this command."}));
        }
        for item in rotate::due(&workspace, only)? {
            let next = if let Some(producer) = &item.producer {
                let entry = workspace.resolve(&item.user, producer)?;
                let automatic = entry
                    .generator
                    .as_ref()
                    .is_some_and(|g| g.automatic_retirement.is_some());
                let flag = match safix_core::service_rotation::phase(&workspace, entry)? {
                    Some(_) if automatic && deploy => continue,
                    Some(_) if automatic => " --deploy",
                    Some(
                        safix_core::service_rotation::Phase::Previous
                        | safix_core::service_rotation::Phase::Retiring,
                    ) => " --retire",
                    _ => "",
                };
                format!("safix rotate{flag} {} {producer}", item.user)
            } else {
                item.remedy()
            };
            out.push(json!({"user":item.user,"name":item.name,"state":"manual","next":next}));
        }
    }
    Ok(status)
}
