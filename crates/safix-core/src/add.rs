//! Add a declaration and its first value in the same commit.
mod entry;

use crate::declaration_file::edit;
use crate::model::TypedKind;
use crate::progress::{Progress, note};
use crate::{
    Error, Result, Workspace, declaration, generate, service_rotation, set, signing, stage::Stage,
};
use entry::Entry;

/// Public declaration metadata. A supplied value travels only through `ValueSource`.
#[derive(Default)]
pub struct Request {
    /// Holder of the new entry.
    pub user: String,
    /// Declaration key, in either case.
    pub key: String,
    /// Optional delivery description.
    pub description: Option<String>,
    /// Declared rotation policy.
    pub rotation: Option<String>,
    /// First day the issuer no longer accepts this value, in UTC.
    pub expires: Option<String>,
    /// Other subjects who may read the value.
    pub readers: Vec<String>,
    /// Grants restricted to declared machines.
    pub machines: Vec<String>,
    /// Generator to run instead of reading a value.
    pub kind: Option<TypedKind>,
    /// Generator options as key=value pairs.
    pub options: Vec<String>,
    /// Name under which to store the generator's public output.
    pub public: Option<String>,
    /// Stop after committing the declaration and policy.
    pub no_value: bool,
    /// Accept disk-backed staging for generators that need temporary files.
    pub allow_disk_staging: bool,
}

// Only the digest of the public arguments enters the local recovery record.
fn fingerprint(ws: &Workspace, r: &Request) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        ws.profile(),
        &r.user,
        &r.key,
        &r.description,
        &r.rotation,
        &r.expires,
        &r.readers,
        &r.machines,
        r.kind.map(TypedKind::as_str),
        &r.options,
        &r.public,
        r.no_value,
        r.allow_disk_staging,
    ))
    .map_err(|_| invalid("cannot encode declaration arguments"))?;
    Ok(crate::digest::sha256_hex(&bytes))
}

impl Request {
    /// The public half available alongside this generator's secret.
    #[must_use]
    pub fn public_role(&self) -> Option<&'static str> {
        crate::typed::options::roles(self.kind?).first().copied()
    }

    /// Check temporary storage before interactive input or editing the project.
    ///
    /// # Errors
    /// Returns the same staging refusal as `generate`.
    pub fn check_staging(&self) -> Result<()> {
        if !self.no_value
            && self.kind.is_some_and(|kind| {
                kind.needs_envelope()
                    || kind.converts()
                    || matches!(
                        kind,
                        TypedKind::SshPrivateKey
                            | TypedKind::RsaPrivateKey
                            | TypedKind::JwkPrivateKey
                            | TypedKind::OpenpgpPrivateKey
                    )
            })
        {
            crate::staging::Staging::establish(self.allow_disk_staging)?;
        }
        Ok(())
    }
}

fn invalid(rule: impl Into<String>) -> Error {
    Error::DeclarationInvalid {
        file: "safix add".to_owned(),
        table: "new entry".to_owned(),
        rule: rule.into(),
    }
}

fn instructions(file: &str, lines: &[String]) -> String {
    let lines = lines.join("\n  flake.safix.");
    format!("in {file}, inside the module's attribute set, add:\n  flake.safix.{lines}")
}

fn proposed(
    entry: &Entry<'_>,
    target: &edit::Target,
    original: &str,
    profile: &str,
) -> Result<String> {
    if target.toml() {
        return entry.toml(original, profile);
    }
    let lines = entry.nix();
    declaration::add_assignments(original, &lines)
        .ok_or_else(|| invalid(instructions(&target.relative, &lines)))
}

fn require_tools(ws: &Workspace, request: &Request, name: &str) -> Result<()> {
    if request.no_value {
        return Ok(());
    }
    ws.sops().require_program()?;
    if let Some(kind) = request.kind {
        crate::typed::require_tool(kind, name)?;
        if kind.needs_envelope() {
            if ws.resolved_without_nix() {
                let placed = ws.placement_name(name)?;
                generate::prepare_fragments(
                    ws,
                    &request.user,
                    &[placed],
                    request.allow_disk_staging,
                )?;
            } else {
                crate::sandbox::Envelope::probe(ws.nix(), ws.root())?;
            }
        }
    }
    Ok(())
}

/// Declare and store one entry. Validate the result before reading the value.
///
/// # Errors
/// Refuses an existing entry, an unsafe edit or any failure to write and commit.
pub fn run(
    ws: &Workspace,
    progress: &dyn Progress,
    source: &mut dyn set::ValueSource,
    interaction: &mut dyn generate::Interaction,
    request: &Request,
) -> Result<i32> {
    let guard = ws
        .rotation_guard
        .as_ref()
        .ok_or_else(|| invalid("open an editing session first"))?;
    let action = service_rotation::Edit::Add(fingerprint(ws, request)?);
    if let Some((completed, true)) = &guard.recovered
        && completed == &action
    {
        note(progress, "already added, completed just now");
        next(ws, progress, request, &entry::name(&request.key)?);
        return Ok(0);
    }
    let entry = Entry::new(ws, request)?;
    request.check_staging()?;
    let target = edit::Target::addition(ws, &request.user)?;
    let file = &target.relative;
    let original = ws.read_relative(file)?.unwrap_or_default();
    let edited = proposed(&entry, &target, &original, ws.profile())?;
    if ws.changed_gitlink()?.is_some() {
        return Err(invalid(
            "record the existing vault change before adding a secret",
        ));
    }
    if let Some(session) = &ws.signed {
        session.check_rules(ws)?;
    }
    let mut stage = Stage::new(ws)?;
    let fresh = &mut stage.workspace;
    let path = fresh.absolute(file)?;
    if fresh.read_relative(file)?.as_deref() != Some(&original) {
        return Err(invalid(
            "the declaration changed while preparing the edit; retry",
        ));
    }
    edit::atomic_write(&path, &edited)?;
    let explain = |_: &Error| {
        if !target.toml() {
            note(progress, &instructions(file, &entry.nix()));
        }
    };
    let policy = fresh.absolute(".sops.yaml")?;
    fresh.write_policy_to(&policy).inspect_err(explain)?;
    let placed = fresh.placement_name(&entry.name)?;
    let placement = fresh.resolve(&request.user, &placed).inspect_err(explain)?;
    if placement.owner != request.user
        || placement.generator.as_ref().and_then(|g| g.kind) != request.kind
        || placement.rotation.as_ref().map(|r| &r.policy) != request.rotation.as_ref()
        || placement.expires != request.expires
    {
        return Err(invalid(
            "the edited declaration does not resolve to the requested entry",
        ));
    }
    require_tools(fresh, request, &entry.name)?;
    if let Some(session) = &ws.signed {
        session.sign_edit(ws, fresh, &mut Vec::new())?;
        std::fs::copy(signing::local_path(ws)?, signing::local_path(fresh)?)
            .map_err(|_| invalid("cannot stage the verified trust record"))?;
        fresh.signed = signing::Session::open(fresh, session.options)?;
    }
    prepare(fresh, request, &entry)?;
    let status = if request.no_value {
        0
    } else if request.kind.is_some() {
        generate::run(
            fresh,
            progress,
            interaction,
            &request.user,
            generate::Select::Name(&placed),
            generate::Options {
                allow_disk_staging: request.allow_disk_staging,
                ..generate::Options::default()
            },
        )?
    } else {
        set::run(fresh, progress, source, &request.user, &entry.name)?
    };
    if status == 0 {
        stage.publish(ws, guard, progress, action)?;
        next(ws, progress, request, &entry.name);
    }
    Ok(status)
}

fn prepare(ws: &Workspace, r: &Request, entry: &Entry<'_>) -> Result<()> {
    for name in entry.names() {
        let p = ws.resolve_in_profile(&r.user, name)?;
        let exists = if let Some(path) = &p.public {
            ws.vault_absolute(path)?
                .try_exists()
                .map_err(|cause| Error::FileUnwritable {
                    path: path.clone(),
                    cause,
                })?
        } else {
            set::holds_value(ws, &p.file, &p.key)?
        };
        if exists {
            return Err(invalid(
                "a stored value already exists; review it before adding this entry",
            ));
        }
    }
    Ok(())
}

fn next(ws: &Workspace, progress: &dyn Progress, request: &Request, name: &str) {
    let verb = match (request.no_value, request.kind) {
        (false, _) => "get",
        (true, None) => "set",
        (true, Some(_)) => "generate",
    };
    let profile = if ws.profile_selected() {
        format!("--profile {} ", ws.profile())
    } else {
        String::new()
    };
    note(
        progress,
        &format!("Next: safix {profile}{verb} {} {name}", request.user),
    );
}
