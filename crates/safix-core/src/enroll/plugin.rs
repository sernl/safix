//! Enrolling the key of a declared age plugin as a recovery recipient.
//!
//! The card ceremony's other half, for every plugin that is not the card: a
//! FIDO2 key through age-plugin-fido2-hmac, a TPM through age-plugin-tpm, a
//! Secure Enclave through age-plugin-se, or any plugin the declarations name in
//! `flake.safix.agePlugins` or `[age_plugins]`. The plugin's own tool makes the
//! identity, so nothing here provisions a device; what is shared with the card
//! is everything after the identity exists — the block appended to the identity
//! file, the recipient added to the person's recovery recipients, the re-wrap
//! and commit, clan, the hook, and the proof with the identity alone.
//!
//! # Where the identity comes from
//!
//! One of three places, in this order: an identity file the plugin already
//! wrote (`--identity`), a recipient whose plugin decrypts with its default
//! identity (`--recipient`, the plugins `age -j <name>` drives), or the
//! plugin's declared generator, run with the operator's terminal on its
//! standard input and error and its standard output read here and printed
//! nowhere. The identity line is the plugin's handle to a key held in the
//! device; it is written only to the identity file `safix keygen` appends to.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use super::{
    Ceremony, Options, Run, declares_anchor, proof, read_identity_file, recipients_before, reload,
};
use crate::error::{Error, Result};
use crate::progress::{Progress, log, note};
use crate::recipient::{self, Kind, Plugin, Role};
use crate::workspace::Workspace;
use crate::{declaration, delegation, keygen, scratch, staging};

/// What `safix enroll --plugin` asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// The declared plugin, by the name its recipients carry.
    pub plugin: String,
    /// An identity file the plugin wrote, whose identity line is enrolled.
    pub identity: Option<PathBuf>,
    /// The recipient to enroll, when no identity file or generator names it.
    pub recipient: Option<String>,
    /// The recovery anchor, when the one derived from the recipient is not
    /// what is wanted.
    pub anchor: Option<String>,
}

/// An identity obtained from the plugin, before anything is written.
struct Obtained {
    /// The line the plugin decrypts with.
    stub: String,
    /// The recipient it decrypts for.
    recipient: String,
}

/// Enroll one plugin key for one person, and prove it.
///
/// # Errors
///
/// Before anything is written: [`Error::PluginIsTheCard`],
/// [`Error::RecipientKindUndeclared`], [`Error::UnknownUser`],
/// [`Error::ScaffoldOutOfScope`], [`Error::PluginNoGenerator`],
/// [`Error::PluginGenerateFailed`], [`Error::PluginIdentityUnreadable`],
/// [`Error::BadRecipient`], [`Error::PluginAnchorUnusable`],
/// [`Error::EnrollHookUnreadable`], [`Error::NoDeclarationFile`] and the
/// staging refusals. After the identity is appended:
/// [`Error::RecipientsLost`] and [`Error::EnrollHookFailed`] among them. A
/// proof that does not pass comes back in [`Run::proven`].
pub(super) fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    user: &str,
    request: &Request,
    options: &Options,
) -> Result<Run> {
    workspace.require_nix(
        "enroll",
        "it writes the enrolled key into nix declarations, and these are a declaration file",
        format!(
            "\n\nRecord the key's recipient by hand in safix.toml instead, under\n[users.{user}.recovery_recipients.<anchor>]"
        ),
    )?;
    let name = request.plugin.as_str();
    if name == recipient::BUILT_IN_PLUGIN {
        return Err(Error::PluginIsTheCard);
    }
    let plugins = workspace.age_plugins()?.clone();
    let Some(plugin) = plugins.get(name).cloned() else {
        return Err(Error::RecipientKindUndeclared {
            recipient: request
                .recipient
                .clone()
                .unwrap_or_else(|| format!("age1{name}1")),
            plugin: name.to_owned(),
            declared: plugins.0.keys().cloned().collect(),
        });
    };

    scratch::set_floor(workspace.root());
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;

    workspace.require_user(user)?;
    workspace.refuse_unwalkable_storage()?;
    let scope = delegation::over_person(workspace, user)?;
    scope.announce(progress);
    let before = recipients_before(workspace, options.trust_declared_recipients)?;

    let obtained = checked_identity(name, &plugin, &plugins, request)?;
    let anchor = match &request.anchor {
        Some(anchor) => anchor.clone(),
        None => default_anchor(name, &obtained.recipient),
    };

    let mut ceremony = Ceremony {
        workspace: reload(workspace)?,
        progress,
        user,
        serial: anchor.clone(),
        options,
        scope,
        before,
        hook: String::new(),
    };
    let root = ceremony.workspace.root().display().to_string();
    ceremony.hook = ceremony
        .workspace
        .enroll_hook()
        .map_err(|refusal| match refusal {
            Error::NixEvalFailed { .. } => Error::EnrollHookUnreadable { root },
            other => other,
        })?;
    let relative = crate::adduser::scaffold_path(user);
    let declaration = ceremony.declaration(&relative)?;
    if !crate::declaration_file::names::is_name(&anchor) {
        return Err(Error::PluginAnchorUnusable {
            anchor,
            file: relative,
            reason: "is not a name: it is lower-case letters, digits, - and _, and starts with a letter or digit",
        });
    }
    if declares_anchor(&declaration, &anchor) && !declaration.contains(&obtained.recipient) {
        return Err(Error::PluginAnchorUnusable {
            anchor,
            file: relative,
            reason: "already names another recipient there",
        });
    }
    let staging = staging::Staging::establish(options.allow_disk_staging)?;

    append_block(progress, name, user, &anchor, &obtained)?;
    wire(&mut ceremony, name, &relative, &anchor, &obtained.recipient)?;
    ceremony.workspace = reload(&ceremony.workspace)?;
    ceremony.register_with_clan(&obtained.recipient)?;
    ceremony.run_hook(&obtained.recipient)?;
    prove(&ceremony, &staging, name, &anchor, &obtained)
}

/// The identity the request names, refused unless this plugin decrypts for its
/// recipient as safix will write files to it.
fn checked_identity(
    name: &str,
    plugin: &Plugin,
    plugins: &recipient::Plugins,
    request: &Request,
) -> Result<Obtained> {
    let obtained = obtain(name, plugin, request)?;
    match recipient::refuse(&obtained.recipient, plugins, Role::Recovery)? {
        Kind::Plugin(found) if found == name => {}
        Kind::X25519 | Kind::Hybrid => {}
        Kind::Tagged { .. } => refuse_tag_without_v2(name)?,
        _ => {
            return Err(Error::PluginIdentityUnreadable {
                plugin: name.to_owned(),
                origin: origin(name, plugin, request),
            });
        }
    }
    Ok(obtained)
}

/// Refuse enrolling a tagged recipient for a plugin that cannot open the
/// `p256tagv2` stanzas every tagged write safix permits produces.
///
/// safix writes a tagged recipient only with an age of 1.4.0 or later, or a
/// sops that parses tagged recipients itself, and both write `p256tagv2`. A
/// plugin release that reads only the earlier `p256tag` form would be enrolled
/// as a recovery key that opens nothing, which its proof would find only after
/// the declaration, the re-wrap and the commit.
fn refuse_tag_without_v2(name: &str) -> Result<()> {
    let needed = recipient::tag_v2_plugin_release(name);
    let report = Command::new(format!("age-plugin-{name}"))
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let found = recipient::reported_version(&report);
    match (needed, found) {
        (Some(needed), Some(found)) if found >= needed => Ok(()),
        _ => Err(Error::TagRecipientPluginUnsupported {
            plugin: name.to_owned(),
            found: found.map(recipient::format_version).unwrap_or_default(),
            needed: needed.map(recipient::format_version),
        }),
    }
}

/// The identity block onto the end of the identity file, once.
fn append_block(
    progress: &dyn Progress,
    name: &str,
    user: &str,
    anchor: &str,
    obtained: &Obtained,
) -> Result<()> {
    if read_identity_file()?
        .lines()
        .any(|line| line.trim() == obtained.stub)
    {
        note(
            progress,
            "the key's identity line is already in your identity file; nothing was appended.",
        );
        return Ok(());
    }
    let block = format!(
        "# safix: age-plugin-{name} identity for {user}, recovery anchor {anchor}\n\
        # Recipient: {}\n\
        {}\n",
        obtained.recipient, obtained.stub
    );
    let keyfile = keygen::identity_file();
    keygen::prepare_identity_file(&keyfile, progress)?;
    keygen::append_to_identity_file(&keyfile, &block)?;
    log(
        progress,
        &format!(
            "safix: appended the age-plugin-{name} identity to {}. It holds no private key: \
            the key stays in the device.",
            keyfile.display()
        ),
    );
    Ok(())
}

/// Open a file the person's audience governs with the key's identity line
/// alone, and report.
fn prove(
    ceremony: &Ceremony<'_>,
    staging: &staging::Staging,
    name: &str,
    anchor: &str,
    obtained: &Obtained,
) -> Result<Run> {
    let file = proof::file_to_prove_with(&ceremony.workspace, ceremony.user)?;
    let directory = staging.directory(Path::new("proof"))?;
    let source = proof::write_isolated_source(&directory, &obtained.stub)?;
    log(
        ceremony.progress,
        &format!(
            "safix: proving the key opens {file} with no other identity reachable. Answer \
            the plugin if it asks."
        ),
    );
    let outcome = proof::decrypt_with(&ceremony.workspace, &source, &file)?;
    let shown = ceremony
        .workspace
        .vault_absolute(&file)
        .map_or_else(|_| file.clone(), |path| path.display().to_string());
    ceremony.progress.write(&epilogue(
        ceremony.user,
        name,
        anchor,
        &obtained.recipient,
        &outcome,
        &obtained.stub,
        &shown,
    ));
    Ok(Run {
        proven: outcome.proven(),
    })
}

/// Add the recipient to the person's recovery recipients, re-wrap, commit.
fn wire(
    ceremony: &mut Ceremony<'_>,
    name: &str,
    relative: &str,
    anchor: &str,
    recipient: &str,
) -> Result<()> {
    let original = ceremony.declaration(relative)?;
    let edited = match declaration::add_recovery_recipient(&original, anchor, recipient) {
        declaration::Edit::Inserted(edited) => {
            log(
                ceremony.progress,
                &format!(
                    "safix: adding the key to {}'s recoveryRecipients in {relative} as {anchor}",
                    ceremony.user
                ),
            );
            edited
        }
        declaration::Edit::AlreadyPresent => {
            note(
                ceremony.progress,
                "the key's recipient is already among them; nothing was added.",
            );
            original.clone()
        }
        declaration::Edit::NoAnchor => {
            return Err(Error::NoDeclarationFile {
                user: ceremony.user.to_owned(),
                file: relative.to_owned(),
            });
        }
    };
    let mut message = format!(
        "feat(safix): enroll the age-plugin-{name} key {anchor} as a recovery recipient for {}",
        ceremony.user
    );
    if let Some(context) = ceremony.scope.commit_context() {
        message.push_str("\n\n");
        message.push_str(&context);
    }
    ceremony.commit_declaration(
        relative,
        &original,
        &edited,
        &format!("chore(safix): re-wrap governed files for the enrollment of {anchor}"),
        &message,
    )
}

/// Where the identity was read from, as a refusal names it.
fn origin(name: &str, plugin: &Plugin, request: &Request) -> String {
    if let Some(path) = &request.identity {
        path.display().to_string()
    } else if let Some(recipient) = &request.recipient {
        format!("--recipient {recipient}")
    } else {
        let arguments = plugin.generate.as_deref().unwrap_or_default().join(" ");
        format!("the output of age-plugin-{name} {arguments}")
    }
}

/// The identity line and recipient, from wherever the request says.
fn obtain(name: &str, plugin: &Plugin, request: &Request) -> Result<Obtained> {
    let text: Zeroizing<String> = if let Some(path) = &request.identity {
        Zeroizing::new(
            std::fs::read_to_string(path).map_err(|cause| Error::FileUnreadable {
                path: path.display().to_string(),
                cause,
            })?,
        )
    } else if request.recipient.is_some() {
        Zeroizing::new(String::new())
    } else {
        let arguments = plugin
            .generate
            .as_ref()
            .ok_or_else(|| Error::PluginNoGenerator {
                plugin: name.to_owned(),
            })?;
        generate(name, arguments)?
    };
    let unreadable = || Error::PluginIdentityUnreadable {
        plugin: name.to_owned(),
        origin: origin(name, plugin, request),
    };
    let stub = match identity_line(name, &text) {
        Ok(Some(line)) => line,
        Ok(None) => recipient::default_identity(name).ok_or_else(unreadable)?,
        Err(()) => return Err(unreadable()),
    };
    let recipient = request
        .recipient
        .clone()
        .or_else(|| recipient_line(name, &text))
        .ok_or_else(unreadable)?;
    Ok(Obtained { stub, recipient })
}

/// Run the plugin's declared generator: the operator's terminal on its standard
/// input and error, its standard output read and printed nowhere.
fn generate(name: &str, arguments: &[String]) -> Result<Zeroizing<String>> {
    let failed = |status: i32| Error::PluginGenerateFailed {
        plugin: name.to_owned(),
        arguments: arguments.join(" "),
        status,
    };
    // The generator reads the terminal as its standard input, in whatever mode
    // it finds it, so it gets the terminal as the operator left it.
    let lent = crate::terminal::lent();
    let output = Command::new(format!("age-plugin-{name}"))
        .args(arguments)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output();
    drop(lent);
    let output = output.map_err(|_| failed(127))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(failed(output.status.code().unwrap_or(1)));
    }
    String::from_utf8(stdout.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| failed(0))
}

/// The one `AGE-PLUGIN-<NAME>-1…` line of a plugin's output; nothing when
/// there is none, and a refusal when there is more than one.
fn identity_line(name: &str, text: &str) -> std::result::Result<Option<String>, ()> {
    let prefix = format!("AGE-PLUGIN-{}-1", name.to_ascii_uppercase());
    let mut found = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&prefix));
    let first = found.next().map(str::to_owned);
    if found.next().is_some() {
        return Err(());
    }
    Ok(first)
}

/// The recipient a plugin's output names on a comment line: its own type when
/// it names one, else the first age recipient on a line that calls itself a
/// public key or a recipient.
fn recipient_line(name: &str, text: &str) -> Option<String> {
    let named: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('#'))
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("public key") || lower.contains("recipient")
        })
        .filter_map(|line| {
            line.split_whitespace()
                .find(|word| word.starts_with("age1"))
        })
        .collect();
    named
        .iter()
        .find(|candidate| recipient::declared_type(candidate) == Some(name))
        .or_else(|| named.first())
        .map(|candidate| (*candidate).to_owned())
}

/// The anchor a recipient is declared under when none is given: the plugin's
/// name and the first eight characters of the recipient's data.
fn default_anchor(name: &str, recipient: &str) -> String {
    let data = recipient.rsplit_once('1').map_or("", |(_, data)| data);
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("{name}-{}", data.chars().take(8).collect::<String>())
}

/// What was done, what it proves, and what is still outstanding.
fn epilogue(
    user: &str,
    name: &str,
    anchor: &str,
    recipient: &str,
    outcome: &proof::Outcome,
    stub: &str,
    file: &str,
) -> String {
    let mut text = format!(
        "\nsafix: the age-plugin-{name} key {anchor} is enrolled for {user}.\n\
        \n\
        What was done:\n\
        \x20 - its identity line appended to your identity file, beside whatever was there\n\
        \x20 - its recipient added to {user}'s recoveryRecipients as {anchor}\n\
        \x20 - .sops.yaml regenerated and every governed file re-wrapped to it\n\
        \x20 - committed\n\
        \n\
        \x20   {recipient}\n\
        \n"
    );
    let tail = match outcome {
        proof::Outcome::Proven { file } => format!(
            "The proof passed: {file} opened with the key's identity line as the only\n\
            identity reachable.\n"
        ),
        proof::Outcome::Refused { status, .. } => format!(
            "The enrollment is INCOMPLETE: the proof did not pass. The decryption exited\n\
            {status} trying to open {file} with the key alone, and its own message is above.\n\
            \n\
            Nothing has been undone, because nothing is wrong with what was written: the\n\
            identity, the recipient and the re-wrap are additive and correct on their own.\n\
            Repeat only the proof once the key answers:\n\
            \n\
            \x20   printf '%s\\n' '{stub}' > key-only.txt\n\
            \x20   SOPS_AGE_KEY_FILE=key-only.txt sops -d {file} > /dev/null\n"
        ),
    };
    text.push_str(&tail);
    text
}

#[cfg(test)]
mod tests {
    use super::{default_anchor, identity_line, recipient_line};

    /// What age-plugin-tpm 1.0.1 printed for `--generate --tpm-recipient`
    /// against its simulator.
    const TPM: &str = "\
# Created: 2026-12-24 13:21:53.974521516 +1300 NZDT m=+0.070739128
# Recipient: age1tpm1qfwezc79w9y7mjthlupt36mq9spa0f6rpg7ec46p2mjw4dj23v4wv2q9q83

AGE-PLUGIN-TPM-1QGQQQKQQYVQQKQQZQPEQQQQQZQQPJQQTQQPSQYQQYPWEZC79W9Y7MJTHLUPT36MQ9SPA0F6RPG7EC46P2MJW4DJ23V4WVQPQ8CC73QJ54H5XD7S629SQTPZHVXEXW28JT8PDNJQK90UTWZP90HGQQLSQYPXEY4R4PSPHM5X3UPN68T5NZT7SJHVKKMJ4FFAALKCV0G0V4LD0KQQSJCT4EEM43RT3JQQKYXNL8HCS95JVRJSMKX8SM9K0WXGRHFMM92XLCQQA5YZ042NEW5JJNK7DMRKP93L8PUAXHTAKGCPAA46KXA9YWUC2TFDVPLM3MDP96MWJFCPKRLY2KSJTVF6PVEPAFLDRQQ3QQZL5H2W3M34CMSTWMRXLR90YRDZPZKWGZK7H7E079KLCCSSVRLFMQYKHSJGA
";

    /// The shape age-plugin-fido2-hmac 0.5.0 prints for `-g` when the
    /// credential decrypts with the default identity, as its
    /// `cmd/age-plugin-fido2-hmac/main.go` writes it.
    const FIDO2: &str = "\
# created: 2026-12-27T10:00:00Z
# public key: age1fido2-hmac1qqpszqgyqcszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqhx9ar
# public key: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
# for decryption, use `age -d -j fido2-hmac` without any identity file.
";

    #[test]
    fn a_tpm_identity_file_gives_its_identity_line_and_its_recipient() {
        let line = identity_line("tpm", TPM).unwrap().unwrap();
        assert!(line.starts_with("AGE-PLUGIN-TPM-1QGQQQKQQ") && line.ends_with("KHSJGA"));
        assert_eq!(
            recipient_line("tpm", TPM).as_deref(),
            Some("age1tpm1qfwezc79w9y7mjthlupt36mq9spa0f6rpg7ec46p2mjw4dj23v4wv2q9q83")
        );
    }

    #[test]
    fn the_plugins_own_recipient_is_preferred_over_an_earlier_or_later_native_one() {
        assert!(identity_line("fido2-hmac", FIDO2).unwrap().is_none());
        assert!(
            recipient_line("fido2-hmac", FIDO2)
                .unwrap()
                .starts_with("age1fido2-hmac1")
        );
        let native_first = FIDO2.replace(
            "# public key: age1fido2-hmac1",
            "# public key (later): age1fido2-hmac1",
        );
        let reordered: String = {
            let mut lines: Vec<&str> = native_first.lines().collect();
            lines.swap(1, 2);
            lines.join("\n")
        };
        assert!(
            recipient_line("fido2-hmac", &reordered)
                .unwrap()
                .starts_with("age1fido2-hmac1")
        );
    }

    #[test]
    fn two_identity_lines_for_the_plugin_are_refused_rather_than_one_picked() {
        let doubled = format!("{TPM}AGE-PLUGIN-TPM-1QQQQ\n");
        assert!(identity_line("tpm", &doubled).is_err());
    }

    #[test]
    fn a_line_that_only_mentions_a_recipient_in_passing_outside_a_comment_is_not_read() {
        assert_eq!(recipient_line("tpm", "age1tpm1qqqq recipient\n"), None);
    }

    #[test]
    fn the_default_anchor_is_the_plugin_and_the_start_of_the_data() {
        assert_eq!(
            default_anchor("fido2-hmac", "age1fido2-hmac1qqpszqgyqcszqgpq"),
            "fido2-hmac-qqpszqgy"
        );
        assert_eq!(default_anchor("se", "age1se1abcdefghij"), "se-abcdefgh");
        assert_eq!(default_anchor("a.b", "age1a.b1zzzzzzzzz"), "a-b-zzzzzzzz");
    }
}
