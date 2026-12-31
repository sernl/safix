//! The Rust half of the declaration-file agreement check.
//!
//! `safix-projection-dump resolve <safix.toml> <repository-root> <out-dir>`
//! writes every attribute the Rust resolver computes as `<attribute>.json` and
//! the policy as `policyText`, each in one canonical form, so a check can
//! compare them byte for byte with what the nix resolver evaluates.
//!
//! `safix-projection-dump refusal <safix.toml> <repository-root>` prints the
//! refusal code the file draws and exits zero, or exits one when the file
//! resolves.
//!
//! `safix-projection-dump canonicalize <in.json> <out.json>` rewrites a JSON
//! document into the same canonical form, which is how the nix half's output
//! reaches the comparison.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use safix_core::declaration_file;
use safix_core::nix::Attribute;

fn fail(message: &str) -> ExitCode {
    eprintln!("safix-projection-dump: {message}");
    ExitCode::from(2)
}

fn short_name(attribute: Attribute) -> &'static str {
    let path = attribute.as_str();
    path.rsplit('.').next().unwrap_or(path)
}

fn resolve(file: &Path, root: &Path, out: &Path) -> ExitCode {
    let projection = match declaration_file::load(file, root)
        .and_then(|declarations| declaration_file::resolve(&declarations))
    {
        Ok(projection) => projection,
        Err(error) => return fail(&format!("{} {error}", error.code())),
    };
    for attribute in Attribute::ALL {
        if attribute == Attribute::Signing && projection.json(attribute).is_null() {
            continue;
        }
        let written = if attribute == Attribute::PolicyText {
            fs::write(out.join("policyText"), projection.policy_text())
        } else {
            fs::write(
                out.join(format!("{}.json", short_name(attribute))),
                projection.json(attribute).to_string(),
            )
        };
        if let Err(error) = written {
            return fail(&error.to_string());
        }
    }
    ExitCode::SUCCESS
}

fn refusal(file: &Path, root: &Path) -> ExitCode {
    match declaration_file::load(file, root)
        .and_then(|declarations| declaration_file::resolve(&declarations))
    {
        Ok(_) => ExitCode::from(1),
        Err(error) => {
            println!("{}", error.code());
            ExitCode::SUCCESS
        }
    }
}

fn canonicalize(input: &Path, output: &Path) -> ExitCode {
    let parsed = fs::read_to_string(input)
        .map_err(|error| error.to_string())
        .and_then(|text| {
            serde_json::from_str::<serde_json::Value>(&text).map_err(|error| error.to_string())
        });
    match parsed.and_then(|value| fs::write(output, value.to_string()).map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&error),
    }
}

fn installation(root: &Path, machine: &str, user: &str) -> ExitCode {
    let user = (!user.is_empty()).then_some(user);
    let mut installed = match declaration_file::resolve_machine(root, machine, user) {
        Ok(i) => i,
        Err(e) => return fail(&e.to_string()),
    };
    for s in &mut installed.secrets {
        if s.path.is_empty() {
            s.path = format!("/run/safix/{}", s.name);
        }
    }
    for t in &mut installed.templates {
        if t.path.is_empty() {
            t.path = format!("/run/safix/{}", t.name);
        }
    }
    let value = serde_json::json!({"secrets":installed.secrets,"templates":installed.templates,"keyFile":installed.age_key_file,"sshKeyPaths":installed.age_ssh_key_paths.unwrap_or_default(),"useTmpfs":installed.use_tmpfs,"keepGenerations":installed.keep_generations,"logging":installed.logging});
    print!("{value}");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["resolve", file, root, out] => resolve(Path::new(file), Path::new(root), Path::new(out)),
        ["install", root, machine, user] => installation(Path::new(root), machine, user),
        ["plan", root, machine, user] => {
            let user = (!user.is_empty()).then_some(*user);
            match declaration_file::resolve_machine(Path::new(root), machine, user) {
                Ok(plan) => {
                    print!("{}", serde_json::json!(plan));
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error.to_string()),
            }
        }
        ["refusal", file, root] => refusal(Path::new(file), Path::new(root)),
        ["canonicalize", input, output] => canonicalize(Path::new(input), Path::new(output)),
        _ => fail(
            "usage: resolve <file> <root> <out> | install <root> <machine> <user> | plan <root> <machine> <user> | refusal <file> <root> | canonicalize <in> <out>",
        ),
    }
}
