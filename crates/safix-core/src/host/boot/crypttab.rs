use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::{Builder, Bundle, Image, Phase, Result, io};

pub(in crate::host) const SCRIPT: &str = "/lib/cryptsetup/scripts/safix";
pub(in crate::host) const CONTENTS: &str = include_str!("keyscript");
const TABLE: &str = "/etc/crypttab";

fn table() -> Result<String> {
    match fs::read_to_string(TABLE) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(io(Path::new(TABLE))(err)),
    }
}

fn rows(text: &str) -> impl Iterator<Item = (usize, [&str; 4])> {
    text.lines().enumerate().filter_map(|(index, line)| {
        let mut fields = line.split_ascii_whitespace();
        let target = fields.next()?;
        if target.starts_with('#') {
            return None;
        }
        Some((index + 1, [target, fields.next()?, fields.next()?, fields.next()?]))
    })
}

fn references(options: &str) -> bool {
    options.split(',').any(|o| o.strip_prefix("keyscript=") == Some(SCRIPT))
}

pub(in crate::host) fn referenced() -> Result<bool> {
    Ok(rows(&table()?).any(|(_, fields)| references(fields[3])))
}

fn candidates(bundle: Option<&Bundle>) -> impl Iterator<Item = &str> {
    bundle.into_iter().flat_map(|b| &b.manifest.secrets).filter_map(|s| {
        let name = s.name.as_str();
        (s.needed_for == Phase::Initrd && !name.is_empty() && !name.starts_with(['-', '.'])
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)))
            .then_some(name)
    })
}

impl Image {
    pub(super) fn broken_lines(&self, bundle: Option<&Bundle>) -> Result<Vec<usize>> {
        if !matches!(self.builder, Builder::Initramfs) {
            return Ok(Vec::new());
        }
        Ok(rows(&table()?).filter_map(|(line, [_, _, name, options])| {
            (references(options) && !candidates(bundle).any(|entry| entry == name)).then_some(line)
        }).collect())
    }

    pub(in crate::host) fn disk_preview(&self, bundle: Option<&Bundle>) -> Result<String> {
        let mut text = String::from("Keep the disk passphrase slot and have the passphrase at hand for the first boot.");
        if matches!(self.builder, Builder::Dracut) {
            text.push_str("\nFor systemd cryptsetup, use /run/safix-for-initrd/NAME as the key file in /etc/crypttab.");
            return Ok(text);
        }
        let table = table()?;
        let mut disks = rows(&table).filter(|(_, [_, _, key, options])| {
            *key == "none" && options.split(',').any(|o| o == "luks")
                && !options.split(',').any(|o| o.starts_with("keyscript="))
        });
        let mut names = candidates(bundle);
        text.push_str("\nSafix does not edit /etc/crypttab.");
        if let (Some((line, [target, source, _, options])), None, Some(name), None) =
            (disks.next(), disks.next(), names.next(), names.next())
        {
            let initrd = if options.split(',').any(|o| o == "initramfs") { "" } else { ",initramfs" };
            let _ = write!(text, "\nFor this disk, replace line {line} with:\n{target} {source} {name} {options}{initrd},keyscript={SCRIPT}");
        } else {
            let _ = write!(text, "\nExample only, replace the target, source and entry name:\nroot UUID=DISK-UUID NAME luks,initramfs,keyscript={SCRIPT}");
            for (line, [target, source, _, _]) in rows(&table) {
                let _ = write!(text, "\nLine {line}: {target} {source}");
            }
            for name in candidates(bundle) {
                let _ = write!(text, "\nInitrd entry: {name}");
            }
        }
        text.push_str("\nAfter deploying the bundle, rebuild with: update-initramfs -u -k all");
        Ok(text)
    }
}
