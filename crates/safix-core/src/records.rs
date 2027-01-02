//! Reject an unsupported format before interpreting or replacing its payload.

use crate::{Error, Result, Workspace, age_audience, definition};

#[derive(Clone, Copy)]
pub(crate) enum Sidecar {
    Definition,
    Audience,
    Stamp,
}

impl Sidecar {
    pub(crate) fn check(self, bytes: &[u8]) -> Result<()> {
        let tag = bytes
            .split(u8::is_ascii_whitespace)
            .next()
            .unwrap_or_default();
        let kind = match self {
            Self::Definition
                if tag == definition::FORMAT.as_bytes() || tag == b"safix-definition-v1" =>
            {
                return Ok(());
            }
            Self::Audience if tag == age_audience::FORMAT.as_bytes() => return Ok(()),
            Self::Stamp if tag == b"v1" || tag == b"v2" => return Ok(()),
            Self::Definition => "generator definition",
            Self::Audience => "raw age audience",
            Self::Stamp => "timestamp",
        };
        Err(Error::RecordUnsupported { kind })
    }

    pub(crate) fn read(self, workspace: &Workspace, path: &str) -> Result<Option<String>> {
        let text = workspace.read_vault_relative(path)?;
        if let Some(record) = &text {
            self.check(record.as_bytes())?;
        }
        Ok(text)
    }
}

// A future writer may change the payload shape as well as the version. Read
// only the discriminator on a schema error, never relax the actual decoder.
#[derive(serde::Deserialize)]
struct Version {
    version: u32,
}

pub(crate) fn version(bytes: &[u8]) -> Option<u32> {
    serde_json::from_slice::<Version>(bytes)
        .ok()
        .map(|v| v.version)
}
