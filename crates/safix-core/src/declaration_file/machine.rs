//! The resolved installer inputs, before the bundle chooses its store paths.

use std::path::PathBuf;

use crate::install::{ManifestLogging, ManifestSecret, ManifestTemplate};

/// Everything installed for one system or one person on it.
/// Ciphertext paths are relative to the repository; an empty output path
/// requests the store default for that phase.
#[derive(Debug, Clone)]
pub struct MachineInstall {
    /// Encrypted entries and conversions.
    pub secrets: Vec<ManifestSecret>,
    /// Public text rendered at installation.
    pub templates: Vec<ManifestTemplate>,
    /// The machine must first enroll a recipient.
    pub pending: bool,
    /// The selected subject's public key, if enrolled.
    pub recipient: Option<String>,
    /// Every bootloader entry consents to an unencrypted boot partition.
    pub accept_unencrypted_boot: bool,
    /// Age identity on the destination.
    pub age_key_file: Option<String>,
    /// Explicit SSH identities, or the platform default when absent.
    pub age_ssh_key_paths: Option<Vec<String>>,
    /// Absolute executable and arguments supplying the SSH identity.
    pub age_ssh_key_command: Option<Vec<String>>,
    /// Destination keyring for OpenPGP.
    pub gnupg_home: Option<PathBuf>,
    /// Number of generations retained; zero keeps all.
    pub keep_generations: usize,
    /// Request a non-swappable tmpfs instead of ramfs.
    pub use_tmpfs: bool,
    /// Installer reporting controls.
    pub logging: ManifestLogging,
}
