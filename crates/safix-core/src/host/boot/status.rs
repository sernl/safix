use std::fs::{self, File};
use std::path::Path;

use serde::Serialize;

use super::{Builder, Identity, Image, Result, check_identity, inspect, io, sealed};
use crate::Secret;
use crate::digest::sha256_hex;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::host) struct Status {
    builder: &'static str,
    protection: &'static str,
    identity_ready: bool,
    images_current: bool,
    stale_kernels: Vec<String>,
}

impl Status {
    pub(in crate::host) fn summary(&self) -> String {
        let identity = if self.identity_ready { "ready" } else { "unavailable or mismatched" };
        let images = if self.images_current { "current" } else { "missing or stale" };
        let mut message = format!(
            "Boot: {}; protection: {}; identity: {identity}; images: {images}",
            self.builder, self.protection
        );
        if !self.stale_kernels.is_empty() {
            message.push_str(": ");
            message.push_str(&self.stale_kernels.join(", "));
        }
        message
    }
}

impl Builder {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Initramfs => "initramfs-tools",
            Self::Dracut => "dracut",
        }
    }
}

// Both builders can list names without extracting sensitive files to temporary storage.
pub(super) fn marker(bundle: &str, identity: &Secret) -> String {
    format!("version-{bundle}-{}", sha256_hex(identity.expose()))
}

impl Image {
    fn checked_identity(&self) -> Result<Secret> {
        match &self.identity {
            Identity::Plain(path) => {
                check_identity(path)?;
                Secret::read_from(&mut File::open(path).map_err(io(path))?)
            }
            Identity::Sealed { tpm2_v1 } => {
                let credential = sealed::read(tpm2_v1)?;
                sealed::with_credential(credential.expose(), |_| Ok(()))?;
                Ok(credential)
            }
        }
    }

    pub(in crate::host) fn status(&self, bundle: Option<&str>) -> Result<Status> {
        let identity = self.checked_identity().ok();
        let expected = bundle.zip(identity.as_ref()).map(|(id, key)| marker(id, key));
        let boot = Path::new("/boot");
        let mut found = false;
        let mut stale_kernels = Vec::new();
        for entry in fs::read_dir(boot).map_err(io(boot))? {
            let file = entry.map_err(io(boot))?.file_name();
            let Some(version) = file.to_str().and_then(|s| s.strip_prefix("vmlinuz-")) else {
                continue;
            };
            if version.contains("rescue") {
                continue;
            }
            found = true;
            let image = boot.join(format!("initrd.img-{version}"));
            let image = if image.exists() {
                image
            } else {
                boot.join(format!("initramfs-{version}.img"))
            };
            if !expected.as_ref().is_some_and(|name| {
                image.is_file() && inspect(self.builder, &image, Some(name)).unwrap_or(false)
            }) {
                stale_kernels.push(version.to_owned());
            }
        }
        stale_kernels.sort_unstable();
        Ok(Status {
            builder: self.builder.name(),
            protection: if self.protected() { "tpm2" } else { "unencrypted" },
            identity_ready: identity.is_some(),
            images_current: found && stale_kernels.is_empty(),
            stale_kernels,
        })
    }
}
