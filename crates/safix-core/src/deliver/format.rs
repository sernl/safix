//! The four formats `safix env` prints a delivery in.
//!
//! Each output is built whole in a buffer that zeroes itself and written once,
//! so a value the format cannot carry is refused before the first byte of any
//! value reaches the output.
//!
//! - `shell`: `export NAME='value'` lines. A POSIX single-quoted string is
//!   byte-transparent in `sh`, `dash`, `bash` and `zsh`, so every byte but NUL
//!   round-trips, with `'` written `'\''`.
//! - `dotenv`: `NAME='value'` lines, single-quoted because docker compose,
//!   python-dotenv and the Node `dotenv` package read single-quoted values
//!   literally where some of them expand `$` in double quotes. A value holding
//!   `'`, CR, LF or a byte that is not UTF-8 has no literal spelling here and is
//!   refused.
//! - `json`: one flat object, variable to string; a value that is not UTF-8 is
//!   refused.
//! - `gha`: an `::add-mask::` command for every non-empty line of every value
//!   on the output, then every variable appended to the file `GITHUB_ENV` names
//!   in the multi-line `NAME<<DELIMITER` form. The masks come first so that no
//!   later step can print a value before the runner knows to hide it, and line
//!   by line because the runner matches masks against log lines.

use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

use super::{Delivery, Value};

/// A format `safix env` prints in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    /// `export NAME='value'`.
    Shell,
    /// `NAME='value'`.
    Dotenv,
    /// One JSON object.
    Json,
    /// GitHub Actions masks and the `GITHUB_ENV` file.
    Gha,
}

impl Format {
    /// Every format's name, in the order the help lists them.
    pub const NAMES: &[&str] = &["shell", "dotenv", "json", "gha"];

    /// The format a name selects.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "shell" => Some(Self::Shell),
            "dotenv" => Some(Self::Dotenv),
            "json" => Some(Self::Json),
            "gha" => Some(Self::Gha),
            _ => None,
        }
    }

    /// The format's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Dotenv => "dotenv",
            Self::Json => "json",
            Self::Gha => "gha",
        }
    }
}

/// The file `env --format gha` appends to.
///
/// # Errors
///
/// [`Error::GithubEnvUnset`] when `GITHUB_ENV` is unset or empty.
pub fn runner_file() -> Result<PathBuf> {
    std::env::var_os("GITHUB_ENV")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(Error::GithubEnvUnset)
}

/// Refuse a variable the format cannot set.
///
/// GitHub Actions refuses to let a step set a variable whose name begins
/// `GITHUB_`, and `NODE_OPTIONS`, which [`super::RESERVED_VARIABLES`] already
/// refuses everywhere.
///
/// # Errors
///
/// [`Error::VariableRefused`] naming the entry.
pub fn check_variables<'a>(
    format: Format,
    variables: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    if format != Format::Gha {
        return Ok(());
    }
    for (entry, variable) in variables {
        if variable.starts_with("GITHUB_") {
            return Err(Error::VariableRefused {
                entry: entry.to_owned(),
                variable: variable.to_owned(),
                reason: "GitHub Actions does not let a step set a variable beginning GITHUB_",
            });
        }
    }
    Ok(())
}

/// Bytes that hold values, zeroed when dropped.
type Text = Zeroizing<Vec<u8>>;

/// The bytes of a delivered value, or a refusal for a file-shaped one.
fn bytes_of(entry: &str, value: &Value) -> Result<Zeroizing<Vec<u8>>> {
    match value {
        Value::Inline(secret) => {
            let mut bytes = Zeroizing::new(Vec::with_capacity(secret.len()));
            secret
                .write_to(&mut *bytes)
                .map_err(|cause| Error::SecretRead { cause })?;
            Ok(bytes)
        }
        Value::File(_) => Err(Error::PathNotDeliverable {
            entry: entry.to_owned(),
        }),
    }
}

/// Write `delivery` to `out` in `format`; for `gha`, append to `runner` too.
///
/// # Errors
///
/// [`Error::ValueNotRepresentable`] naming the entry a format cannot carry,
/// [`Error::PathNotDeliverable`] for a file-shaped value, and
/// [`Error::FileUnwritable`] when the output or the runner file cannot be
/// written.
pub fn write(
    format: Format,
    delivery: &Delivery,
    out: &mut dyn Write,
    runner: Option<&Path>,
) -> Result<()> {
    let unwritable = |path: &str| {
        let path = path.to_owned();
        move |cause| Error::FileUnwritable { path, cause }
    };
    let (printed, appended) = match format {
        Format::Shell => (shell(delivery)?, None),
        Format::Dotenv => (dotenv(delivery)?, None),
        Format::Json => (json(delivery)?, None),
        Format::Gha => {
            let (masks, file) = gha(delivery)?;
            (masks, Some(file))
        }
    };
    out.write_all(&printed)
        .and_then(|()| out.flush())
        .map_err(unwritable("standard output"))?;
    if let Some(appended) = appended {
        let runner = runner.ok_or(Error::GithubEnvUnset)?;
        let shown = runner.display().to_string();
        std::fs::OpenOptions::new()
            .append(true)
            .open(runner)
            .and_then(|mut file| file.write_all(&appended))
            .map_err(unwritable(&shown))?;
    }
    Ok(())
}

/// `export NAME='value'` lines.
fn shell(delivery: &Delivery) -> Result<Zeroizing<Vec<u8>>> {
    let mut printed = Zeroizing::new(Vec::new());
    for one in &delivery.delivered {
        let bytes = bytes_of(&one.entry, &one.value)?;
        printed.extend_from_slice(b"export ");
        printed.extend_from_slice(one.variable.as_bytes());
        printed.extend_from_slice(b"='");
        for byte in bytes.iter() {
            if *byte == b'\'' {
                printed.extend_from_slice(b"'\\''");
            } else {
                printed.push(*byte);
            }
        }
        printed.extend_from_slice(b"'\n");
    }
    Ok(printed)
}

/// `NAME='value'` lines.
fn dotenv(delivery: &Delivery) -> Result<Zeroizing<Vec<u8>>> {
    let mut printed = Zeroizing::new(Vec::new());
    for one in &delivery.delivered {
        let bytes = bytes_of(&one.entry, &one.value)?;
        if std::str::from_utf8(&bytes).is_err()
            || bytes
                .iter()
                .any(|byte| matches!(byte, b'\'' | b'\r' | b'\n'))
        {
            return Err(Error::ValueNotRepresentable {
                entry: one.entry.clone(),
                format: "dotenv",
                reason: "a single quote, a line break or a byte that is not UTF-8 has no \
                         literal dotenv spelling; use --format json or --format shell",
            });
        }
        printed.extend_from_slice(one.variable.as_bytes());
        printed.extend_from_slice(b"='");
        printed.extend_from_slice(&bytes);
        printed.extend_from_slice(b"'\n");
    }
    Ok(printed)
}

/// One JSON object of variable to value.
fn json(delivery: &Delivery) -> Result<Zeroizing<Vec<u8>>> {
    let mut printed = Zeroizing::new(vec![b'{']);
    for (at, one) in delivery.delivered.iter().enumerate() {
        let bytes = bytes_of(&one.entry, &one.value)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::ValueNotRepresentable {
            entry: one.entry.clone(),
            format: "json",
            reason: "a JSON string holds UTF-8 text only; use --format shell",
        })?;
        if at > 0 {
            printed.push(b',');
        }
        serde_json::to_writer(&mut *printed, &one.variable)
            .and_then(|()| {
                printed.push(b':');
                serde_json::to_writer(&mut *printed, text)
            })
            .map_err(|cause| Error::SecretRead {
                cause: std::io::Error::other(cause),
            })?;
    }
    printed.extend_from_slice(b"}\n");
    Ok(printed)
}

/// The mask commands for the output, and the text for the runner's file.
fn gha(delivery: &Delivery) -> Result<(Text, Text)> {
    let mut printed = Zeroizing::new(Vec::new());
    let mut values: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for one in &delivery.delivered {
        let bytes = bytes_of(&one.entry, &one.value)?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(Error::ValueNotRepresentable {
                entry: one.entry.clone(),
                format: "gha",
                reason: "the runner's environment file holds UTF-8 text only",
            });
        }
        mask(&mut printed, &bytes);
        values.push(bytes);
    }
    // Drill: deleting this loop turns `a_composed_values_component_is_masked`
    // red on the component's missing mask line.
    for component in &delivery.components {
        let mut bytes = Zeroizing::new(Vec::with_capacity(component.len()));
        component
            .write_to(&mut *bytes)
            .map_err(|cause| Error::SecretRead { cause })?;
        mask(&mut printed, &bytes);
    }
    let delimiter = delimiter(&values)?;
    let mut appended = Zeroizing::new(Vec::new());
    for (one, bytes) in delivery.delivered.iter().zip(&values) {
        appended.extend_from_slice(one.variable.as_bytes());
        appended.extend_from_slice(b"<<");
        appended.extend_from_slice(delimiter.as_bytes());
        appended.push(b'\n');
        appended.extend_from_slice(bytes);
        appended.push(b'\n');
        appended.extend_from_slice(delimiter.as_bytes());
        appended.push(b'\n');
    }
    Ok((printed, appended))
}

/// An `::add-mask::` command for every non-empty line of `value`.
fn mask(printed: &mut Text, value: &[u8]) {
    for line in value.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        printed.extend_from_slice(b"::add-mask::");
        for byte in line {
            match byte {
                b'%' => printed.extend_from_slice(b"%25"),
                b'\r' => printed.extend_from_slice(b"%0D"),
                _ => printed.push(*byte),
            }
        }
        printed.push(b'\n');
    }
}

/// A heredoc delimiter of 32 random hex digits that occurs in no value.
fn delimiter(values: &[Zeroizing<Vec<u8>>]) -> Result<String> {
    loop {
        let mut random = [0_u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|cause| Error::FileUnreadable {
                path: "/dev/urandom".to_owned(),
                cause,
            })?;
        let candidate = random
            .iter()
            .fold(String::from("SAFIX_EOF_"), |mut text, byte| {
                let _ = std::fmt::Write::write_fmt(&mut text, format_args!("{byte:02x}"));
                text
            });
        let occurs = values.iter().any(|value| {
            value
                .windows(candidate.len())
                .any(|window| window == candidate.as_bytes())
        });
        if !occurs {
            return Ok(candidate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deliver::{Delivered, Files};
    use crate::secret::Secret;

    fn delivery(pairs: &[(&str, &[u8])]) -> Delivery {
        Delivery {
            delivered: pairs
                .iter()
                .map(|(variable, bytes)| Delivered {
                    entry: variable.to_ascii_lowercase(),
                    variable: (*variable).to_owned(),
                    value: Value::Inline(Secret::read_from(&mut &bytes[..]).expect("reads")),
                })
                .collect(),
            withheld: Vec::new(),
            files: Files::Refused,
            components: Vec::new(),
            masked: Vec::new(),
        }
    }

    fn written(format: Format, pairs: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        write(format, &delivery(pairs), &mut out, None)?;
        Ok(out)
    }

    #[test]
    fn shell_quotes_every_byte() {
        let out = written(Format::Shell, &[("K", b"it's\n\xff$x")]).expect("written");
        assert_eq!(out, b"export K='it'\\''s\n\xff$x'\n");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        #[test]
        fn shell_output_reproduces_every_byte_but_nul(
            value in proptest::collection::vec(1_u8..=255, 0..48)
        ) {
            let out = written(Format::Shell, &[("K", &value)]).expect("written");
            let script = [&out[..], b"printf %s \"$K\""].concat();
            let produced = std::process::Command::new("sh")
                .arg("-c")
                .arg(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&script))
                .output()
                .expect("sh runs");
            proptest::prop_assert_eq!(produced.stdout, value);
        }
    }

    #[test]
    fn shell_output_round_trips_through_sh() {
        let value: &[u8] = b"a'b\"c\n$HOME `x` \\ \xfe\xff end";
        let out = written(Format::Shell, &[("K", value)]).expect("written");
        let script = [&out[..], b"printf %s \"$K\""].concat();
        let produced = std::process::Command::new("sh")
            .arg("-c")
            .arg(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&script))
            .output()
            .expect("sh runs");
        assert_eq!(produced.stdout, value);
    }

    #[test]
    fn dotenv_refuses_what_it_cannot_spell() {
        assert_eq!(
            written(Format::Dotenv, &[("K", b"a $b")]).expect("ok"),
            b"K='a $b'\n"
        );
        for value in [&b"it's"[..], b"a\nb", b"a\rb", b"\xff"] {
            assert!(matches!(
                written(Format::Dotenv, &[("K", value)]),
                Err(Error::ValueNotRepresentable { .. })
            ));
        }
    }

    #[test]
    fn json_is_one_flat_object() {
        let out = written(Format::Json, &[("A", b"1"), ("B", b"\"q\"")]).expect("written");
        assert_eq!(out, b"{\"A\":\"1\",\"B\":\"\\\"q\\\"\"}\n");
        assert!(matches!(
            written(Format::Json, &[("A", b"\xff")]),
            Err(Error::ValueNotRepresentable { .. })
        ));
    }

    #[test]
    fn a_refusal_writes_nothing() {
        let mut out = Vec::new();
        let result = write(
            Format::Dotenv,
            &delivery(&[("A", b"fine"), ("B", b"it's")]),
            &mut out,
            None,
        );
        assert!(result.is_err());
        assert_eq!(out, b"");
    }

    #[test]
    fn gha_refuses_a_github_variable() {
        assert!(check_variables(Format::Gha, [("e", "GITHUB_TOKEN")]).is_err());
        assert!(check_variables(Format::Shell, [("e", "GITHUB_TOKEN")]).is_ok());
    }

    #[test]
    fn gha_masks_every_line_then_appends() {
        let runner = std::env::temp_dir().join(format!("safix-gha-{}", std::process::id()));
        std::fs::write(&runner, b"EARLIER=1\n").expect("runner file");
        let mut out = Vec::new();
        write(
            Format::Gha,
            &delivery(&[("K", b"line one\r\n100%\n\nlast")]),
            &mut out,
            Some(&runner),
        )
        .expect("written");
        assert_eq!(
            out,
            b"::add-mask::line one\n::add-mask::100%25\n::add-mask::last\n".to_vec()
        );
        let appended = std::fs::read(&runner).expect("readable");
        let _ = std::fs::remove_file(&runner);
        let text = String::from_utf8(appended).expect("utf-8");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("EARLIER=1"));
        let header = lines.next().expect("a header");
        let delimiter = header.strip_prefix("K<<").expect("the heredoc form");
        assert_eq!(delimiter.len(), "SAFIX_EOF_".len() + 32);
        assert!(text.ends_with(&format!("last\n{delimiter}\n")));
    }
}
