//! Explicit ciphertext formats, recipients and isolated identity selection.

use crate::Secret;
use crate::offer::{Attempt, Offered};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// A supported ciphertext container, independently of its recipient type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Format {
    #[default]
    /// SOPS YAML.
    Yaml,
    /// SOPS JSON.
    Json,
    /// SOPS dotenv.
    Dotenv,
    /// SOPS INI.
    Ini,
    /// SOPS binary document.
    Binary,
    /// Native age file.
    Age,
}

impl Format {
    /// Infer a declared storage format from a recognized extension.
    ///
    /// # Errors
    ///
    /// Refuses unknown extensions rather than guessing a text format.
    pub fn from_path(path: &Path) -> crate::Result<Self> {
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("yaml" | "yml") => Ok(Self::Yaml),
            Some("json") => Ok(Self::Json),
            Some("env" | "dotenv") => Ok(Self::Dotenv),
            Some("ini") => Ok(Self::Ini),
            Some("bin" | "binary") => Ok(Self::Binary),
            Some("age") => Ok(Self::Age),
            _ if path.file_name().is_some_and(|name| name == ".env") => Ok(Self::Dotenv),
            _ => Err(document_error(
                "detect format",
                path,
                "unrecognized ciphertext extension; select a format explicitly",
            )),
        }
    }

    /// The format spelling accepted by declarations and SOPS.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Dotenv => "dotenv",
            Self::Ini => "ini",
            Self::Binary => "binary",
            Self::Age => "age",
        }
    }
}

/// Identity locations used by a single cryptographic operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Identities {
    /// Native age identities in a protected file, which may be
    /// passphrase-encrypted.
    pub age_key_file: Option<PathBuf>,
    /// SSH private keys, offered to sops and to age alike.
    pub age_ssh_key_paths: Vec<PathBuf>,
    /// An explicitly selected `GnuPG` keyring.
    pub gnupg_home: Option<PathBuf>,
    /// The kinds of identity offered, each in a child of its own, in this
    /// order; a kind left out is not offered. Kept out of the migration
    /// receipt, which records where the identities were and nothing else.
    #[serde(skip, default = "crate::offer::IdentityKind::default_order")]
    pub order: Vec<crate::offer::IdentityKind>,
    /// Only process-level CLI discovery may inherit ambient identity sources.
    #[serde(skip)]
    pub inherit_environment: bool,
}

impl Default for Identities {
    fn default() -> Self {
        Self {
            age_key_file: None,
            age_ssh_key_paths: Vec::new(),
            gnupg_home: None,
            order: crate::offer::IdentityKind::default_order(),
            inherit_environment: false,
        }
    }
}

impl Identities {
    /// Discover the current CLI's configured identities without reading their contents.
    ///
    /// # Errors
    ///
    /// [`crate::Error::IdentityOrderInvalid`] when `SAFIX_IDENTITY_ORDER` is
    /// not an order.
    pub fn from_environment() -> crate::Result<Self> {
        let surroundings = crate::offer::Surroundings::process();
        Ok(Self {
            age_key_file: surroundings.identity_file(),
            age_ssh_key_paths: crate::offer::ssh_keys_from_environment(),
            gnupg_home: surroundings.keyring(),
            order: crate::offer::order_from_environment()?,
            inherit_environment: true,
        })
    }
}

/// One whole encrypted document or a key selected from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Source {
    /// The ciphertext file.
    pub path: PathBuf,
    /// Explicit container format; defaults to YAML.
    #[serde(default)]
    pub format: Format,
    /// Slash-separated selection, or empty for the entire document.
    #[serde(default)]
    pub key: String,
}

fn nonempty_environment(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// Deny the sops child every Vault server and every Azure Key Vault
/// unless the operator named an allowlist, so a file's `vault_address` or Key
/// Vault URL cannot receive the operator's credentials (GHSA-jgf3-f6rg-8x3h).
pub(crate) fn deny_vault_servers_by_default(command: &mut Command) {
    for variable in ["SOPS_HC_VAULT_ALLOWLIST", "SOPS_AZKV_ALLOWLIST"] {
        if nonempty_environment(variable).is_none() {
            command.env(variable, "none");
        }
    }
}

fn document_error(operation: &'static str, path: &Path, cause: &'static str) -> crate::Error {
    crate::Error::DocumentOperation {
        operation,
        path: path.to_string_lossy().into_owned(),
        cause: cause.to_owned(),
    }
}

/// A writer whose entire initialized allocation is wiped on drop.
#[derive(Default)]
struct PrivateBytes {
    bytes: Zeroizing<Vec<u8>>,
    limit: Option<u64>,
}

impl PrivateBytes {
    fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl Write for PrivateBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Reserve into a fresh allocation so realloc never frees unwiped plaintext.
        let required =
            self.bytes.len().checked_add(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::OutOfMemory, "document is too large")
            })?;
        if self
            .limit
            .is_some_and(|limit| !u64::try_from(required).is_ok_and(|size| size <= limit))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private output exceeds its size limit",
            ));
        }
        if required > self.bytes.capacity() {
            let capacity = required
                .max(self.bytes.capacity().saturating_mul(2))
                .max(4096);
            let mut replacement = Zeroizing::new(Vec::new());
            replacement.try_reserve_exact(capacity).map_err(|_| {
                io::Error::new(io::ErrorKind::OutOfMemory, "document allocation failed")
            })?;
            replacement.extend_from_slice(&self.bytes);
            self.bytes = replacement;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn wipe_json(value: &mut Value) {
    match value {
        Value::String(string) => string.zeroize(),
        Value::Array(values) => {
            for value in values {
                wipe_json(value);
            }
        }
        Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                key.zeroize();
                wipe_json(&mut value);
            }
        }
        _ => {}
    }
    *value = Value::Null;
}

struct PrivateJson(Value);

impl Drop for PrivateJson {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}

pub(crate) fn executable(variable: &str, fallback: &str) -> OsString {
    nonempty_environment(variable).unwrap_or_else(|| fallback.into())
}

/// A sops child offered `attempt`'s identities, or, with none, only the
/// keyring an encryption to `pgp:` recipients reads public keys from.
pub(crate) fn sops_command(identities: &Identities, attempt: Option<&Attempt>) -> Command {
    let mut command = Command::new(executable("SAFIX_SOPS", "sops"));
    crate::identity::configure_pinentry(&mut command);
    if let Some(attempt) = attempt {
        attempt.apply_to_sops(&mut command);
    } else {
        crate::offer::withhold_from_sops(&mut command, identities.inherit_environment);
        if let Some(home) = &identities.gnupg_home {
            command.env("GNUPGHOME", home);
        }
    }
    if nonempty_environment("SOPS_GPG_EXEC").is_none()
        && let Some(program) = nonempty_environment("SAFIX_GPG")
    {
        command.env("SOPS_GPG_EXEC", program);
    }
    deny_vault_servers_by_default(&mut command);
    command
}

/// An age child, decrypting with `attempt`'s identities when one is given, and
/// what it reads on its standard input to get them.
fn age_command(attempt: Option<&Attempt>) -> (Command, Option<&[u8]>) {
    let mut command = Command::new(executable("SAFIX_AGE", "age"));
    let mut input = None;
    if let Some(attempt) = attempt {
        command.arg("--decrypt");
        input = attempt.apply_to_age(&mut command);
    }
    (command, input)
}

/// The first attempt that succeeds, or the refusal that ends the search.
///
/// Only a child whose identities did not open the document leaves something for
/// the next kind to try. One that opened it and then failed, over a document
/// that is damaged or a tool that did not start, would fail the same way again,
/// after asking a hardware key for nothing.
fn first_success<T>(
    attempts: &[Attempt],
    path: &Path,
    operation: &'static str,
    mut run: impl FnMut(&Attempt) -> crate::Result<T>,
) -> crate::Result<T> {
    let mut refusal = None;
    for attempt in attempts {
        match run(attempt) {
            Ok(value) => return Ok(value),
            Err(error) => {
                let unopened = crate::offer::is_unopened(&error);
                refusal = Some(error);
                if !unopened {
                    break;
                }
            }
        }
    }
    Err(refusal.unwrap_or_else(|| document_error(operation, path, "nothing was tried")))
}

pub(crate) fn drain_private(
    mut pipe: impl Read,
    limit: Option<u64>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut output = PrivateBytes {
        limit,
        ..PrivateBytes::default()
    };
    let mut scratch = Zeroizing::new([0_u8; 16 * 1024]);
    loop {
        match pipe.read(&mut *scratch) {
            Ok(0) => return Ok(output.bytes),
            Ok(count) => {
                let chunk = scratch.get(..count).ok_or(io::ErrorKind::InvalidData)?;
                output.write_all(chunk)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
}

#[derive(Clone, Copy)]
enum Limit<'a> {
    Normal,
    Bytes(u64),
    Store(&'a crate::store_process::Budget),
}

/// Run a filter without retaining diagnostics that could contain decrypted data.
/// The feeder and reader run concurrently to avoid pipe-capacity deadlocks.
///
/// `offered` is what the operation offered, for the refusal it ends with when
/// none of it opens the document.
fn filter(
    command: &mut Command,
    input: Option<&[u8]>,
    source: &Source,
    operation: &'static str,
    limit: Limit<'_>,
    offered: Option<Offered<'_>>,
) -> crate::Result<PrivateBytes> {
    let limit = match limit {
        Limit::Normal => None,
        Limit::Bytes(bytes) => Some(bytes),
        Limit::Store(budget) => {
            let reply = budget.filter(command, input.as_slice()).map_err(|cause| {
                budget.failure(cause, false, |_| {
                    document_error(
                        operation,
                        &source.path,
                        "could not run cryptographic subprocess",
                    )
                })
            })?;
            if !reply.status.success() {
                return Err(crate::Error::DocumentOperation {
                    operation,
                    path: source.path.to_string_lossy().into_owned(),
                    cause: failure_cause(command, Some(reply.status), true, offered),
                });
            }
            return Ok(PrivateBytes {
                bytes: reply.stdout,
                limit: None,
            });
        }
    };
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = command.spawn().map_err(|_| {
        document_error(
            operation,
            &source.path,
            "could not start cryptographic subprocess",
        )
    })?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(document_error(
            operation,
            &source.path,
            "cryptographic subprocess output is unavailable",
        ));
    };

    let mut output = PrivateBytes::default();
    let (writer_ok, reader_ok) = std::thread::scope(|scope| {
        let feeder = match input {
            Some(bytes) => match child.stdin.take() {
                Some(mut stdin) => Some(scope.spawn(move || stdin.write_all(bytes).is_ok())),
                None => return (false, false),
            },
            None => None,
        };

        let reader_ok = match drain_private(stdout, limit) {
            Ok(bytes) => {
                output.bytes = bytes;
                true
            }
            Err(_) => false,
        };
        if !reader_ok {
            let _ = child.kill();
        }
        let writer_ok = feeder.is_none_or(|thread| thread.join().unwrap_or(false));
        (writer_ok, reader_ok)
    });

    if !writer_ok || !reader_ok {
        let _ = child.kill();
    }
    let status = child.wait().ok();
    if !writer_ok || !reader_ok || !status.is_some_and(|status| status.success()) {
        return Err(crate::Error::DocumentOperation {
            operation,
            path: source.path.to_string_lossy().into_owned(),
            cause: failure_cause(command, status, writer_ok && reader_ok, offered),
        });
    }
    Ok(output)
}

/// The exit status sops gives when no identity it holds opens a document's
/// data key.
pub(crate) const SOPS_NO_IDENTITY_OPENS: i32 = 128;

/// Which subprocess failed and how it ended, without its standard error.
///
/// The standard error is never read: sops quotes a line of the document it
/// was given when that line does not parse, and the line can be a value.
fn failure_cause(
    command: &Command,
    status: Option<std::process::ExitStatus>,
    piped: bool,
    offered: Option<Offered<'_>>,
) -> String {
    let program = command.get_program();
    let name = Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy();
    let invocation = command.get_args().next().map_or_else(
        || name.clone().into_owned(),
        |first| format!("{name} {}", first.to_string_lossy()),
    );
    let code = status.and_then(|status| status.code());
    let sops = program == executable("SAFIX_SOPS", "sops").as_os_str();
    let age = program == executable("SAFIX_AGE", "age").as_os_str();
    // Judged by the status alone: a child that ends for want of an identity can
    // do so before it has read what it was being sent.
    let unopened = offered.filter(|_| {
        (sops && code == Some(SOPS_NO_IDENTITY_OPENS)) || (age && !sops && code == Some(1))
    });
    let ended = match (piped || unopened.is_some(), code) {
        (false, _) => "stopped exchanging data with safix".to_owned(),
        (true, Some(code)) => format!("exited with status {code}"),
        (true, None) => "ended without an exit status".to_owned(),
    };
    let mut cause = format!("{invocation} {ended}");
    if let Some(offered) = &unopened {
        let what = if sops {
            "the document's data key"
        } else {
            "the file"
        };
        let _ = write!(cause, ": {}", offered.sentence(what));
    }
    if age
        && code == Some(1)
        && let Some(policy) = post_quantum_policy(command)
    {
        cause.push_str(&policy);
    }
    cause.push_str(" (its standard error is not shown, because it can quote a value)");
    if let Some(offered) = &unopened {
        cause.push_str(&offered.detail());
    }
    cause
}

/// The refusal `AGE_PQC_REQUIRED` in age's environment imposes on this call,
/// as a likely reason the call failed; `None` where its value refuses nothing.
fn post_quantum_policy(command: &Command) -> Option<String> {
    const VARIABLE: &str = "AGE_PQC_REQUIRED";
    let value = command
        .get_envs()
        .find(|(variable, _)| *variable == VARIABLE)
        .map_or_else(
            || std::env::var_os(VARIABLE),
            |(_, value)| value.map(std::ffi::OsStr::to_os_string),
        )
        .filter(|value| !value.is_empty())?;
    let encrypting = command.get_args().any(|argument| argument == "--encrypt");
    match (value.to_str(), encrypting) {
        (Some("ALLOW_INSECURE"), _) | (Some("ALLOW_ONLY_DECRYPT"), false) => None,
        (Some(refusing @ ("YES" | "ALLOW_ONLY_DECRYPT")), true) => Some(format!(
            ": {VARIABLE}={refusing} is set, under which age refuses to encrypt to a recipient \
             that is not post-quantum, such as an X25519 age1 recipient or an SSH key; \
             {VARIABLE}=ALLOW_INSECURE allows it"
        )),
        (Some("YES"), false) => Some(format!(
            ": {VARIABLE}=YES is set, under which age refuses to decrypt a file encrypted to a \
             recipient that is not post-quantum; {VARIABLE}=ALLOW_ONLY_DECRYPT allows it"
        )),
        _ => Some(format!(
            ": {VARIABLE} is set to a value age does not accept; age accepts YES, \
             ALLOW_ONLY_DECRYPT and ALLOW_INSECURE"
        )),
    }
}

fn check_key(source: &Source, operation: &'static str) -> crate::Result<()> {
    if source.key.is_empty() {
        return Ok(());
    }
    if matches!(source.format, Format::Binary | Format::Age) {
        return Err(document_error(
            operation,
            &source.path,
            "this format does not support keyed documents",
        ));
    }
    if source.key.split('/').any(str::is_empty) {
        return Err(document_error(
            operation,
            &source.path,
            "document key contains an empty path component",
        ));
    }
    Ok(())
}

/// The decrypting child for one attempt, and what it reads on standard input.
fn decrypt_command<'a>(
    source: &Source,
    identities: &Identities,
    json: bool,
    attempt: &'a Attempt,
) -> (Command, Option<&'a [u8]>) {
    if source.format == Format::Age {
        let (mut command, input) = age_command(Some(attempt));
        command.arg("--").arg(&source.path);
        return (command, input);
    }
    let mut command = sops_command(identities, Some(attempt));
    command
        .args(["--config", "/dev/null"])
        .arg("decrypt")
        .arg("--input-type")
        .arg(source.format.as_str())
        .arg("--output-type")
        .arg(if json { "json" } else { source.format.as_str() })
        .arg("--")
        .arg(&source.path);
    (command, None)
}

fn require_local_recipients(source: &Source) -> crate::Result<()> {
    if source.format == Format::Age {
        return Ok(());
    }
    let text = fs::read_to_string(&source.path).map_err(|_| {
        document_error(
            "decrypt",
            &source.path,
            "could not inspect recipient metadata",
        )
    })?;
    let recipients = crate::sops::document::recipients_of(&text)?;
    if recipients.iter().any(|recipient| {
        !recipient.starts_with("age1")
            && !recipient.starts_with("pgp:")
            && !is_ssh_recipient(recipient)
            && recipient != crate::sops::document::THRESHOLD_GROUPS
    }) {
        return Err(document_error(
            "decrypt",
            &source.path,
            "explicit identities cannot authorize unsupported or missing recipient metadata",
        ));
    }
    Ok(())
}

pub(crate) fn prove_with_age_identity(source: &Source, identity_file: &Path) -> crate::Result<i32> {
    require_local_recipients(source)?;
    let identities = Identities {
        age_key_file: Some(identity_file.into()),
        ..Identities::default()
    };
    let attempts = crate::offer::attempts(&identities, source.format != Format::Age)?;
    let could_not_run = || {
        document_error(
            "prove identity",
            &source.path,
            "could not run cryptographic tool",
        )
    };
    let mut code = 1;
    for attempt in &attempts {
        let (mut command, input) = decrypt_command(source, &identities, false, attempt);
        let mut child = command
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|_| could_not_run())?;
        if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
            let _ = stdin.write_all(bytes);
        }
        code = child
            .wait()
            .map_err(|_| could_not_run())?
            .code()
            .unwrap_or(1);
        if code == 0 {
            break;
        }
    }
    Ok(code)
}

fn decrypt(
    source: &Source,
    identities: &Identities,
    json: bool,
    limit: Limit<'_>,
) -> crate::Result<PrivateBytes> {
    if !identities.inherit_environment {
        require_local_recipients(source)?;
    }
    let sops = source.format != Format::Age;
    let attempts = crate::offer::attempts(identities, sops)?;
    let offered = Some(Offered {
        identities,
        attempts: &attempts,
        sops,
    });
    first_success(&attempts, &source.path, "decrypt", |attempt| {
        let (mut command, input) = decrypt_command(source, identities, json, attempt);
        filter(&mut command, input, source, "decrypt", limit, offered)
    })
}

fn parse_document(bytes: &[u8], source: &Source) -> crate::Result<PrivateJson> {
    serde_json::from_slice(bytes)
        .map(PrivateJson)
        .map_err(|_| document_error("decode", &source.path, "invalid decrypted JSON document"))
}

/// Decrypt a whole document or extract one byte-preserving stored value.
///
/// # Errors
///
/// Refuses unavailable identities, corrupt ciphertext and unsupported selections.
pub fn read(source: &Source, identities: &Identities) -> crate::Result<Secret> {
    check_key(source, "read")?;
    let plaintext = decrypt(source, identities, !source.key.is_empty(), Limit::Normal)?;
    if source.key.is_empty() {
        return Secret::read_from(&mut plaintext.as_slice()).map_err(|_| {
            document_error("read", &source.path, "could not load decrypted document")
        });
    }

    extract_json(plaintext.as_slice(), source)
}

pub(crate) fn read_bounded(
    source: &Source,
    identities: &Identities,
    limit: u64,
) -> crate::Result<Secret> {
    if !source.key.is_empty() {
        return Err(document_error(
            "read",
            &source.path,
            "bounded recovery reads require a whole document",
        ));
    }
    let plaintext = decrypt(source, identities, false, Limit::Bytes(limit))?;
    Secret::read_from(&mut plaintext.as_slice())
}

pub(crate) fn encode_private_json(value: &impl Serialize, limit: u64) -> crate::Result<Secret> {
    let mut bytes = PrivateBytes {
        limit: Some(limit),
        ..PrivateBytes::default()
    };
    serde_json::to_writer(&mut bytes, value).map_err(|_| {
        document_error(
            "encode",
            Path::new("<memory>"),
            "private JSON exceeds its limit or cannot be encoded",
        )
    })?;
    Secret::read_from(&mut bytes.as_slice())
}

pub(crate) fn extract_json(bytes: &[u8], source: &Source) -> crate::Result<Secret> {
    let document = parse_document(bytes, source)?;
    let mut selected = &document.0;
    for component in source.key.split('/') {
        selected = match selected {
            Value::Object(values) => values.get(component),
            Value::Array(values) => component
                .parse::<usize>()
                .ok()
                .and_then(|index| values.get(index)),
            _ => None,
        }
        .ok_or_else(|| document_error("read", &source.path, "document key does not exist"))?;
    }
    Secret::from_storage_json(selected).map_err(|_| {
        document_error(
            "read",
            &source.path,
            "document value is not a supported secret",
        )
    })
}

/// What a key path selects out of a decrypted document.
pub(crate) enum Selected {
    /// The document has no such key.
    Absent,
    /// One value; empty for a null.
    Value(Secret),
    /// A map or a list, or a path going through a single value.
    NotOneValue,
}

/// What `key` selects out of a decrypted JSON document, told apart where
/// [`extract_json`] refuses.
///
/// The parsed document is wiped when this returns, as [`extract_json`]'s is.
pub(crate) fn select(bytes: &[u8], key: &[String]) -> Selected {
    let Ok(document) = serde_json::from_slice(bytes).map(PrivateJson) else {
        return Selected::NotOneValue;
    };
    let mut selected = &document.0;
    for component in key {
        let next = match selected {
            Value::Object(values) => values.get(component),
            Value::Array(values) => component
                .parse::<usize>()
                .ok()
                .and_then(|index| values.get(index)),
            _ => return Selected::NotOneValue,
        };
        let Some(next) = next else {
            return Selected::Absent;
        };
        selected = next;
    }
    match selected {
        Value::Null => Selected::Value(Secret::empty()),
        Value::Object(_) | Value::Array(_) => Selected::NotOneValue,
        scalar => Secret::from_storage_json(scalar).map_or(Selected::NotOneValue, Selected::Value),
    }
}

/// The scalar an RFC 6901 pointer selects out of a JSON document, or nothing
/// when the bytes are not JSON, the pointer selects nothing, or what it selects
/// is not a scalar.
///
/// The parsed document is wiped when this returns, as [`extract_json`]'s is.
pub(crate) fn extract_pointer(bytes: &[u8], pointer: &str) -> Option<Secret> {
    let document = serde_json::from_slice(bytes).map(PrivateJson).ok()?;
    let mut selected = &document.0;
    if !pointer.is_empty() {
        let tokens = pointer.strip_prefix('/')?;
        for raw in tokens.split('/') {
            let token = raw.replace("~1", "/").replace("~0", "~");
            selected = match selected {
                Value::Object(values) => values.get(&token),
                Value::Array(values) => token
                    .parse::<usize>()
                    .ok()
                    .filter(|_| token == "0" || !token.starts_with('0'))
                    .and_then(|index| values.get(index)),
                _ => None,
            }?;
        }
    }
    if selected.is_object() || selected.is_array() || selected.is_null() {
        return None;
    }
    Secret::from_storage_json(selected).ok()
}

/// Decrypt one structured document to JSON for a cached installation pass.
///
/// # Errors
///
/// Refuses whole-file formats and failed cryptographic operations.
pub fn read_document_json(source: &Source, identities: &Identities) -> crate::Result<Secret> {
    structured_document(source, identities, Limit::Normal)
}

pub(crate) fn store_document(
    source: &Source,
    identities: &Identities,
    budget: &crate::store_process::Budget,
) -> crate::Result<Secret> {
    structured_document(source, identities, Limit::Store(budget))
}

pub(crate) fn store_age(
    source: &Source,
    identities: &Identities,
    budget: &crate::store_process::Budget,
) -> crate::Result<Zeroizing<Vec<u8>>> {
    decrypt(source, identities, false, Limit::Store(budget)).map(|output| output.bytes)
}

fn structured_document(
    source: &Source,
    identities: &Identities,
    limit: Limit<'_>,
) -> crate::Result<Secret> {
    if matches!(source.format, Format::Binary | Format::Age) {
        return Err(document_error(
            "decode",
            &source.path,
            "format has no structured document",
        ));
    }
    let plaintext = decrypt(source, identities, true, limit)?;
    Secret::read_from(&mut plaintext.as_slice())
}

pub(crate) fn insert_value(
    document: &mut Value,
    components: &[&str],
    replacement: &mut Value,
) -> Result<(), ()> {
    let Some((component, remaining)) = components.split_first() else {
        wipe_json(document);
        *document = std::mem::take(replacement);
        return Ok(());
    };

    match document {
        Value::Object(values) => {
            if remaining.is_empty() {
                if let Some(old) = values.get_mut(*component) {
                    wipe_json(old);
                    *old = std::mem::take(replacement);
                } else {
                    values.insert((*component).to_owned(), std::mem::take(replacement));
                }
                Ok(())
            } else {
                let next = values
                    .entry((*component).to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                insert_value(next, remaining, replacement)
            }
        }
        Value::Array(values) => {
            let index = component.parse::<usize>().map_err(|_| ())?;
            let next = values.get_mut(index).ok_or(())?;
            insert_value(next, remaining, replacement)
        }
        _ => Err(()),
    }
}

pub(crate) fn is_ssh_recipient(recipient: &str) -> bool {
    let mut fields = recipient.split_ascii_whitespace();
    let kind = fields.next().unwrap_or("");
    let key = fields.next().unwrap_or("");
    matches!(kind, "ssh-ed25519" | "ssh-rsa")
        && !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
        && !recipient.chars().any(char::is_control)
}

/// Hybrid X25519 + ML-KEM-768 recipients are `age1pq1` and bech32, and a
/// post-quantum tagged recipient is `age1tagpq1`; age refuses to encrypt one
/// file to such a recipient beside a classic one.
pub(crate) fn is_hybrid_recipient(recipient: &str) -> bool {
    recipient.starts_with("age1pq1") || recipient.starts_with("age1tagpq1")
}

/// A tagged recipient, `age1tag1…` or `age1tagpq1…`.
pub(crate) fn is_tagged_recipient(recipient: &str) -> bool {
    recipient.starts_with("age1tag1") || recipient.starts_with("age1tagpq1")
}

/// What a tool prints for its version, or nothing when it cannot be run.
fn version_report(program: OsString, arguments: &[&str]) -> String {
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default()
}

/// Refuse writing a tagged recipient with a tool that would write it in the
/// stanza form linking every file to its recipient, by the version the tool
/// reports. Nothing is asked of either tool when no recipient is tagged.
///
/// # Errors
///
/// [`crate::Error::TagRecipientNeedsAge`] for a raw age file and
/// [`crate::Error::TagRecipientNeedsSops`] for a SOPS one.
pub(crate) fn refuse_unsupported_tags<R: AsRef<str>>(
    format: Format,
    path: &Path,
    recipients: &[R],
) -> crate::Result<()> {
    if !recipients
        .iter()
        .any(|recipient| is_tagged_recipient(recipient.as_ref()))
    {
        return Ok(());
    }
    let path = path.display().to_string();
    if format == Format::Age {
        let report = version_report(executable("SAFIX_AGE", "age"), &["--version"]);
        return match crate::recipient::age_tag_support(&report) {
            crate::recipient::TagSupport::Native => Ok(()),
            crate::recipient::TagSupport::Missing { found } => {
                Err(crate::Error::TagRecipientNeedsAge { path, found })
            }
        };
    }
    let report = version_report(
        executable("SAFIX_SOPS", "sops"),
        &["--version", "--disable-version-check"],
    );
    match crate::recipient::sops_tag_support(&report) {
        crate::recipient::TagSupport::Native => Ok(()),
        crate::recipient::TagSupport::Missing { found } => {
            Err(crate::Error::TagRecipientNeedsSops { path, found })
        }
    }
}

/// Refuse a raw age file whose audience holds both hybrid and classic
/// recipients, which age cannot encrypt one file to, before anything is
/// written.
pub(crate) fn refuse_mixed_raw_age(file: &str, recipients: &[String]) -> crate::Result<()> {
    let hybrid = recipients
        .iter()
        .filter(|recipient| is_hybrid_recipient(recipient))
        .count();
    if hybrid > 0 && hybrid < recipients.len() {
        return Err(crate::Error::RawAgeRecipientsMixed {
            file: file.to_owned(),
        });
    }
    Ok(())
}

fn recipient_sets<'a>(
    destination: &Source,
    recipients: &'a [String],
) -> crate::Result<(Vec<&'a str>, Vec<&'a str>)> {
    let mut age = Vec::new();
    let mut pgp = Vec::new();

    for recipient in recipients {
        if let Some(fingerprint) = recipient.strip_prefix("pgp:") {
            if destination.format == Format::Age {
                return Err(document_error(
                    "encrypt",
                    &destination.path,
                    "native age does not support PGP recipients",
                ));
            }
            if !matches!(fingerprint.len(), 40 | 64)
                || !fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
            {
                return Err(document_error(
                    "encrypt",
                    &destination.path,
                    "invalid PGP recipient fingerprint",
                ));
            }
            pgp.push(fingerprint);
        } else {
            let native = recipient.starts_with("age1")
                && recipient.len() > 4
                && recipient.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+._-".contains(&byte)
                });
            let ssh = is_ssh_recipient(recipient)
                && (destination.format == Format::Age || !recipient.contains(','));
            if !native && !ssh {
                return Err(document_error(
                    "encrypt",
                    &destination.path,
                    "invalid age recipient",
                ));
            }
            if let Some(crate::recipient::Kind::Ssh(crate::recipient::SshKey::Rsa { bits })) =
                ssh.then(|| crate::recipient::classify(recipient)).flatten()
                && bits < crate::recipient::RSA_MINIMUM_BITS
            {
                return Err(crate::Error::RsaRecipientTooSmall {
                    recipient: recipient.clone(),
                    bits,
                });
            }
            age.push(recipient.as_str());
        }
    }
    if destination.format == Format::Age
        && age.iter().any(|recipient| is_hybrid_recipient(recipient))
        && !age.iter().all(|recipient| is_hybrid_recipient(recipient))
    {
        return Err(crate::Error::RawAgeRecipientsMixed {
            file: destination.path.display().to_string(),
        });
    }
    if age.is_empty() && pgp.is_empty() {
        return Err(document_error(
            "encrypt",
            &destination.path,
            "at least one explicit recipient is required",
        ));
    }
    refuse_unsupported_tags(destination.format, &destination.path, &age)?;
    Ok((age, pgp))
}

fn destination_exists(destination: &Source) -> crate::Result<bool> {
    match fs::symlink_metadata(&destination.path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(document_error(
            "write",
            &destination.path,
            "destination is not a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(document_error(
            "write",
            &destination.path,
            "could not inspect destination",
        )),
    }
}

fn encode_value(destination: &Source, value: &Secret) -> crate::Result<PrivateBytes> {
    let mut encoded = PrivateBytes::default();
    if matches!(destination.format, Format::Ini | Format::Dotenv) {
        value.write_json_to(&mut encoded)
    } else {
        value.write_storage_json_to(&mut encoded)
    }
    .map_err(|_| {
        document_error(
            "encode",
            &destination.path,
            "secret is not representable in the selected format",
        )
    })?;
    Ok(encoded)
}

fn prepare_plaintext(
    destination: &Source,
    value: &Secret,
    identities: &Identities,
    exists: bool,
) -> crate::Result<PrivateBytes> {
    let mut encoded = PrivateBytes::default();
    if destination.key.is_empty() {
        value.write_to(&mut encoded).map_err(|_| {
            document_error("encode", &destination.path, "could not encode plaintext")
        })?;
        if !matches!(destination.format, Format::Binary | Format::Age)
            && std::str::from_utf8(encoded.as_slice()).is_err()
        {
            return Err(document_error(
                "encode",
                &destination.path,
                "whole-document text must be valid UTF-8",
            ));
        }
        return Ok(encoded);
    }

    encoded = encode_value(destination, value)?;
    let mut replacement = parse_document(encoded.as_slice(), destination)?;
    let mut document = if exists {
        let plaintext = decrypt(destination, identities, true, Limit::Normal)?;
        parse_document(plaintext.as_slice(), destination)?
    } else {
        PrivateJson(Value::Object(Map::new()))
    };
    let components: Vec<_> = destination.key.split('/').collect();
    insert_value(&mut document.0, &components, &mut replacement.0).map_err(|()| {
        document_error(
            "encode",
            &destination.path,
            "document key crosses an incompatible value",
        )
    })?;

    // SOPS' JSON-to-dotenv/INI conversion is authoritative. Reject shapes whose
    // conversion could otherwise silently stringify values or discard nesting.
    if matches!(destination.format, Format::Dotenv | Format::Ini) {
        check_text_document(&document.0, destination)?;
    }

    let mut output = PrivateBytes::default();
    serde_json::to_writer(&mut output, &document.0)
        .map_err(|_| document_error("encode", &destination.path, "could not encode document"))?;
    Ok(output)
}

pub(crate) fn check_text_document(value: &Value, destination: &Source) -> crate::Result<()> {
    fn line_value(value: &Value) -> bool {
        value
            .as_str()
            .is_some_and(|text| !text.contains(['\0', '\r', '\n']) && text.trim() == text)
    }

    fn key(name: &str) -> bool {
        !name.is_empty()
            && name.trim() == name
            && !name.contains(['\0', '\r', '\n', '=', '[', ']', '#', ';'])
    }

    let valid = match value {
        Value::Object(values) if destination.format == Format::Dotenv => {
            values.iter().all(|(name, value)| {
                let mut bytes = name.bytes();
                bytes
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                    && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    && line_value(value)
            })
        }
        Value::Object(sections) => sections.iter().all(|(section, values)| {
            key(section)
                && values.as_object().is_some_and(|values| {
                    values
                        .iter()
                        .all(|(name, value)| key(name) && line_value(value))
                })
        }),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(document_error(
            "encode",
            &destination.path,
            "document is not losslessly representable in the selected text format",
        ))
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TemporaryFile {
    path: PathBuf,
    file: File,
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn atomic_replace(destination: &Source, ciphertext: &[u8]) -> crate::Result<()> {
    #[cfg(not(unix))]
    {
        let _ = ciphertext;
        return Err(document_error(
            "write",
            &destination.path,
            "private atomic ciphertext writes require Unix",
        ));
    }

    #[cfg(unix)]
    {
        let parent = destination
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let mut temporary = None;
        for _ in 0..128 {
            let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(
                ".safix-ciphertext-{}-{serial}.tmp",
                std::process::id()
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    temporary = Some(TemporaryFile { path, file });
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    return Err(document_error(
                        "write",
                        &destination.path,
                        "could not create private ciphertext staging file",
                    ));
                }
            }
        }
        let mut temporary = temporary.ok_or_else(|| {
            document_error(
                "write",
                &destination.path,
                "could not allocate ciphertext staging file",
            )
        })?;
        temporary
            .file
            .write_all(ciphertext)
            .and_then(|()| temporary.file.sync_all())
            .map_err(|_| {
                document_error("write", &destination.path, "could not persist ciphertext")
            })?;
        destination_exists(destination)?;
        fs::rename(&temporary.path, &destination.path).map_err(|_| {
            document_error("write", &destination.path, "could not replace ciphertext")
        })?;
        Ok(())
    }
}

/// Update a keyed candidate without changing its recipients or unrelated
/// ciphertext. A false result asks the caller to encrypt the document afresh.
pub(crate) fn set_value(
    destination: &Source,
    value: &Secret,
    identities: &Identities,
) -> crate::Result<bool> {
    check_key(destination, "update")?;
    let public = Zeroizing::new(std::fs::read_to_string(&destination.path).map_err(|_| {
        document_error(
            "update",
            &destination.path,
            "cannot read existing ciphertext",
        )
    })?);
    let Some(index) = crate::sops::document::encrypted_update_index(&public, &destination.key)?
    else {
        return Ok(false);
    };
    let encoded = encode_value(destination, value)?;
    set_encoded(
        destination,
        &index,
        &encoded,
        identities,
        None,
        Limit::Normal,
    )?;
    Ok(true)
}

/// Set one text value at `index` of a document safix does not govern, running
/// sops in `directory` so the layout its configuration asks for is kept.
///
/// The value is written as plain text and never in safix's own byte envelope,
/// which no other reader of the file knows.
///
/// # Errors
///
/// Refuses a value that is not text or that the format has no line for, and
/// failed cryptographic operations.
pub(crate) fn set_text(
    destination: &Source,
    index: &str,
    value: &Secret,
    identities: &Identities,
    directory: Option<&Path>,
    budget: &crate::store_process::Budget,
) -> crate::Result<()> {
    let mut encoded = PrivateBytes::default();
    value
        .write_json_to(&mut encoded)
        .map_err(|_| document_error("encode", &destination.path, "the value is not UTF-8 text"))?;
    set_encoded(
        destination,
        index,
        &encoded,
        identities,
        directory,
        Limit::Store(budget),
    )
}

/// Run `sops set` with an encoded value on its standard input, keeping the
/// document's recipients, data key and unrelated ciphertext.
fn set_encoded(
    destination: &Source,
    index: &str,
    encoded: &PrivateBytes,
    identities: &Identities,
    directory: Option<&Path>,
    limit: Limit<'_>,
) -> crate::Result<()> {
    if matches!(destination.format, Format::Ini | Format::Dotenv) {
        let mut replacement = parse_document(encoded.as_slice(), destination)?;
        let mut shape = PrivateJson(Value::Object(Map::new()));
        let components: Vec<_> = destination.key.split('/').collect();
        insert_value(&mut shape.0, &components, &mut replacement.0).map_err(|()| {
            document_error("update", &destination.path, "invalid text document key")
        })?;
        check_text_document(&shape.0, destination)?;
    }
    if !identities.inherit_environment {
        require_local_recipients(destination)?;
    }
    let attempts = crate::offer::attempts(identities, true)?;
    let offered = Some(Offered::to_sops(identities, &attempts));
    first_success(&attempts, &destination.path, "update", |attempt| {
        let mut command = sops_command(identities, Some(attempt));
        command
            .args(["set", "--value-stdin", "--idempotent", "--input-type"])
            .arg(destination.format.as_str())
            .arg("--output-type")
            .arg(destination.format.as_str())
            .arg(&destination.path)
            .arg(index);
        if let Some(directory) = directory {
            command.current_dir(directory);
        }
        filter(
            &mut command,
            Some(encoded.as_slice()),
            destination,
            "update",
            limit,
            offered,
        )
        .map(drop)
    })
}

/// Re-encrypt every value of a sops candidate under a newly drawn data key,
/// wrapped to the recipients the candidate already names.
///
/// `sops set` and `sops updatekeys` both keep the data key they find, and
/// whoever a file once named can unwrap that key from any earlier commit with
/// their own identity. A value written under it is readable by them whatever
/// the current recipients are. `sops rotate` keeps comments, key order and
/// metadata and replaces the key and the MAC, so every value's ciphertext moves.
pub(crate) fn replace_data_key(destination: &Source, identities: &Identities) -> crate::Result<()> {
    if !identities.inherit_environment {
        require_local_recipients(destination)?;
    }
    let attempts = crate::offer::attempts(identities, true)?;
    let offered = Some(Offered::to_sops(identities, &attempts));
    let rotated = first_success(
        &attempts,
        &destination.path,
        "replace data key",
        |attempt| {
            let mut command = sops_command(identities, Some(attempt));
            command
                .args(["--config", "/dev/null", "rotate", "--input-type"])
                .arg(destination.format.as_str())
                .arg("--output-type")
                .arg(destination.format.as_str())
                .arg(&destination.path);
            filter(
                &mut command,
                None,
                destination,
                "replace data key",
                Limit::Normal,
                offered,
            )
        },
    )?;
    atomic_replace(destination, rotated.as_slice())
}

/// Encrypt text to exactly these recipients as one native age file, returning
/// the ciphertext. `path` only names the file in a refusal.
///
/// # Errors
///
/// Refuses invalid recipients, a set one age file cannot hold, and a failed age.
pub(crate) fn encrypt_age(
    path: &Path,
    plaintext: &[u8],
    recipients: &[String],
    armored: bool,
    budget: &crate::store_process::Budget,
) -> crate::Result<Vec<u8>> {
    let destination = Source {
        path: path.to_path_buf(),
        format: Format::Age,
        key: String::new(),
    };
    let (age, _) = recipient_sets(&destination, recipients)?;
    let (mut command, _) = age_command(None);
    command.arg("--encrypt");
    if armored {
        command.arg("--armor");
    }
    for recipient in age {
        command.arg("--recipient").arg(recipient);
    }
    command.arg("-");
    filter(
        &mut command,
        Some(plaintext),
        &destination,
        "encrypt",
        Limit::Store(budget),
        None,
    )
    .map(|ciphertext| ciphertext.as_slice().to_vec())
}

/// Encrypt a candidate to the supplied recipients. The caller must verify its
/// plaintext before publishing it; structured formats may canonicalize input.
///
/// # Errors
///
/// Refuses unrepresentable values, invalid recipients and failed cryptographic or filesystem operations.
pub(crate) fn write(
    destination: &Source,
    value: &Secret,
    recipients: &[String],
    identities: &Identities,
) -> crate::Result<()> {
    check_key(destination, "write")?;
    let (age, pgp) = recipient_sets(destination, recipients)?;
    let exists = destination_exists(destination)?;
    let plaintext = prepare_plaintext(destination, value, identities, exists)?;
    encrypt_document(
        destination,
        plaintext.as_slice(),
        &age,
        &pgp,
        identities,
        !destination.key.is_empty(),
    )
}

pub(crate) fn write_json_document(
    destination: &Source,
    value: &Value,
    recipients: &[String],
    identities: &Identities,
) -> crate::Result<()> {
    if matches!(destination.format, Format::Dotenv | Format::Ini) {
        check_text_document(value, destination)?;
    }
    let (age, pgp) = recipient_sets(destination, recipients)?;
    let bytes = encode_private_json(value, u64::MAX)?;
    encrypt_document(destination, bytes.expose(), &age, &pgp, identities, true)
}

fn encrypt_document(
    destination: &Source,
    plaintext: &[u8],
    age: &[&str],
    pgp: &[&str],
    identities: &Identities,
    json: bool,
) -> crate::Result<()> {
    let mut command = if destination.format == Format::Age {
        let (mut command, _) = age_command(None);
        command.arg("--encrypt");
        for recipient in age {
            command.arg("--recipient").arg(recipient);
        }
        command.arg("-");
        command
    } else {
        let mut command = sops_command(identities, None);
        // Explicit recipient arguments and an empty configuration isolate writes
        // from repository creation rules and ambient recipient environment.
        for name in [
            "SOPS_AGE_RECIPIENTS",
            "SOPS_PGP_FP",
            "SOPS_KMS_ARN",
            "SOPS_KMS_CONTEXT",
            "SOPS_GCP_KMS_IDS",
            "SOPS_AZURE_KEYVAULT_URLS",
            "SOPS_HC_VAULT_TRANSIT_URI",
        ] {
            command.env_remove(name);
        }
        command
            .arg("--encrypt")
            .arg("--config")
            .arg("/dev/null")
            .arg("--input-type")
            .arg(if json {
                "json"
            } else {
                destination.format.as_str()
            })
            .arg("--output-type")
            .arg(destination.format.as_str());
        if !age.is_empty() {
            command.arg("--age").arg(age.join(","));
        }
        if !pgp.is_empty() {
            command.arg("--pgp").arg(pgp.join(","));
        }
        // Encrypt every leaf, including storage envelopes and keys whose names
        // would otherwise match SOPS' default unencrypted suffix.
        command.arg("--encrypted-regex").arg(".*");
        command.arg("/dev/stdin");
        command
    };

    let ciphertext = filter(
        &mut command,
        Some(plaintext),
        destination,
        "encrypt",
        Limit::Normal,
        None,
    )?;
    atomic_replace(destination, ciphertext.as_slice())
}

#[cfg(test)]
mod tests {
    use super::{
        Format, Source, executable, failure_cause, is_hybrid_recipient, recipient_sets,
        require_local_recipients,
    };
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::PathBuf;
    use std::process::{Command, ExitStatus};

    /// Synthetic throughout: shaped like the real thing, minted by nobody.
    const CLASSIC: &str = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    fn hybrid(filler: char) -> String {
        format!("age1pq1{}", filler.to_string().repeat(1952))
    }

    fn destination(format: Format) -> Source {
        Source {
            path: PathBuf::from("/out/api-token"),
            format,
            key: String::new(),
        }
    }

    fn refused_for_mixing(result: &crate::Result<(Vec<&str>, Vec<&str>)>) -> bool {
        matches!(result, Err(crate::Error::RawAgeRecipientsMixed { .. }))
    }

    #[test]
    fn a_hybrid_recipient_is_named_by_its_prefix_and_a_card_is_not() {
        assert!(is_hybrid_recipient(&hybrid('q')));
        for other in [
            CLASSIC,
            "age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "ssh-ed25519 AAAA",
            "pgp:0123456789ABCDEF0123456789ABCDEF01234567",
        ] {
            assert!(!is_hybrid_recipient(other), "{other} named hybrid");
        }
    }

    #[test]
    fn a_native_age_set_that_mixes_hybrid_and_classic_is_refused() {
        for classic in [CLASSIC, "ssh-ed25519 AAAA"] {
            let recipients = [hybrid('q'), classic.to_owned()];
            assert!(
                refused_for_mixing(&recipient_sets(&destination(Format::Age), &recipients)),
                "a native age set mixing a hybrid recipient and {classic} was not refused"
            );
        }
    }

    #[test]
    fn a_native_age_set_of_hybrid_recipients_is_accepted() {
        let recipients = [hybrid('q'), hybrid('p')];
        let (age, pgp) = recipient_sets(&destination(Format::Age), &recipients)
            .expect("two hybrid recipients make one native age set");
        assert_eq!(age.len(), 2);
        assert_eq!(pgp, Vec::<&str>::new());
    }

    #[test]
    fn a_sops_set_may_mix_hybrid_and_classic() {
        let recipients = [
            hybrid('q'),
            CLASSIC.to_owned(),
            "ssh-ed25519 AAAA".to_owned(),
        ];
        let (age, _) = recipient_sets(&destination(Format::Yaml), &recipients)
            .expect("sops wraps each recipient on its own");
        assert_eq!(age.len(), 3);
    }

    #[test]
    fn require_local_recipients_admits_a_hybrid_recipient() {
        let recipient = hybrid('q');
        assert_eq!(recipient.len(), 1959);
        let path = std::env::temp_dir().join(format!(
            "safix-ciphertext-hybrid-{}.yaml",
            std::process::id()
        ));
        std::fs::write(
            &path,
            format!("a: ENC[AES256_GCM,data:Jg==,type:str]\nsops:\n    age:\n        - recipient: {recipient}\n          enc: x\n"),
        )
        .expect("a scratch document");
        let admitted = require_local_recipients(&Source {
            path: path.clone(),
            format: Format::Yaml,
            key: String::new(),
        });
        let _ = std::fs::remove_file(&path);
        assert!(
            admitted.is_ok(),
            "{:?}",
            admitted.err().map(|error| error.to_string())
        );
    }

    /// What safix says when `age <operation>` exits with status 1 under this
    /// `AGE_PQC_REQUIRED`.
    fn age_failure(operation: &str, required: &str) -> String {
        let mut command = Command::new(executable("SAFIX_AGE", "age"));
        command.arg(operation).env("AGE_PQC_REQUIRED", required);
        failure_cause(&command, Some(ExitStatus::from_raw(1 << 8)), true, None)
    }

    #[test]
    fn a_refusing_post_quantum_policy_is_named_when_age_fails() {
        for required in ["YES", "ALLOW_ONLY_DECRYPT"] {
            let cause = age_failure("--encrypt", required);
            assert!(
                cause.contains(&format!(
                    ": AGE_PQC_REQUIRED={required} is set, under which age refuses to encrypt"
                )),
                "{cause}"
            );
        }
        let cause = age_failure("--decrypt", "YES");
        assert!(
            cause.contains(": AGE_PQC_REQUIRED=YES is set, under which age refuses to decrypt"),
            "{cause}"
        );
        let cause = age_failure("--encrypt", "MAYBE");
        assert!(
            cause.contains(": AGE_PQC_REQUIRED is set to a value age does not accept"),
            "{cause}"
        );
    }

    #[test]
    fn a_post_quantum_policy_that_refuses_nothing_is_not_named() {
        for (operation, required) in [
            ("--encrypt", "ALLOW_INSECURE"),
            ("--decrypt", "ALLOW_INSECURE"),
            ("--decrypt", "ALLOW_ONLY_DECRYPT"),
            ("--encrypt", ""),
        ] {
            let cause = age_failure(operation, required);
            assert!(!cause.contains("AGE_PQC_REQUIRED"), "{cause}");
        }
    }
}
