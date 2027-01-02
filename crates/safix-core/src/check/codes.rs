//! The stable name of a finding.
//!
//! A program reading a report branches on these, never on the paragraph the
//! command prints. The table is the whole of it and sits beside [`Finding`] for
//! the reason the refusal table sits beside [`crate::Error`]: [`Finding`] is
//! `#[non_exhaustive]`, so only a match inside this crate can be exhaustive,
//! and a variant added here does not compile until it is given a line below.
//!
//! The third path segment keeps every code disjoint from the refusal codes,
//! which have two.

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::Finding;

macro_rules! finding_codes {
    ($($variant:ident => $code:literal,)+) => {
        /// The stable name of a finding.
        ///
        /// Closed where [`Finding`] is `#[non_exhaustive]`, so a caller can
        /// cover every code exhaustively.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum FindingCode {
            $(
                #[doc = concat!("The code of [`Finding::", stringify!($variant), "`], `", $code, "`.")]
                $variant,
            )+
        }

        impl FindingCode {
            /// Every code, in the order [`Finding`] declares its variants.
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            /// The code as a report prints it and a program matches it.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }
        }

        impl Finding {
            /// The stable name of this finding.
            #[must_use]
            pub const fn code(&self) -> FindingCode {
                match self {
                    $(Self::$variant { .. } => FindingCode::$variant,)+
                }
            }
        }
    };
}

finding_codes! {
    PolicyMissing => "safix::check::policy_missing",
    PolicyDiffers => "safix::check::policy_differs",
    UngovernableExtra => "safix::check::ungovernable_extra",
    RecipientRosterUnverifiable => "safix::check::recipient_roster_unverifiable",
    RecipientTagDrift => "safix::check::recipient_tag_drift",
    RecipientRosterTagMatched => "safix::check::recipient_roster_tag_matched",
    AgeAudienceChanged => "safix::check::age_audience_changed",
    RecipientDrift => "safix::check::recipient_drift",
    SharedStrayMigration => "safix::check::shared_stray_migration",
    SharedStrayRevocation => "safix::check::shared_stray_revocation",
    ValuelessName => "safix::check::valueless_name",
    ValuelessPublic => "safix::check::valueless_public",
    UnclaimedValue => "safix::check::unclaimed_value",
    StrandedValue => "safix::check::stranded_value",
    StorageRootUnwalkable => "safix::check::storage_root_unwalkable",
    GeneratedOrphan => "safix::check::generated_orphan",
    DefinitionDrift => "safix::check::definition_drift",
    DerivedValueStale => "safix::check::derived_value_stale",
    RotationUpcoming => "safix::check::rotation_upcoming",
    Expired => "safix::check::expired",
    RotationDue => "safix::check::rotation_due",
    RotationPending => "safix::check::rotation_pending",
    Exposed => "safix::check::exposed",
    SignatureInvalid => "safix::check::signature_invalid",
    VaultGitignoreMissing => "safix::check::vault_gitignore_missing",
    VaultCommitDiffers => "safix::check::vault_commit_differs",
    VaultRelocationPending => "safix::check::vault_relocation_pending",
    ValuelessOptional => "safix::check::valueless_optional",
    RestsOnFallback => "safix::check::rests_on_fallback",
    PresenceUnsatisfied => "safix::check::presence_unsatisfied",
    ToolResolvedFromPath => "safix::check::tool_resolved_from_path",
    RecoveryKeyUnused => "safix::check::recovery_key_unused",
    RecoveryKeyPending => "safix::check::recovery_key_pending",
    RecoveryAudienceChanged => "safix::check::recovery_audience_changed",
    MachinePending => "safix::check::machine_pending",
    InitrdIdentityMissing => "safix::check::initrd_identity_missing",
    AskedEachRun => "safix::check::asked_each_run",
}

/// The namespace shared by every finding code.
pub const NAMESPACE: &str = "safix::check::";

impl Display for FindingCode {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    #[test]
    fn every_finding_code_is_under_the_check_namespace_distinct_and_not_a_refusal_code() {
        let mut seen: Vec<&str> = FindingCode::ALL.iter().map(|code| code.as_str()).collect();
        let total = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), total, "two findings share one code");
        for code in FindingCode::ALL {
            let name = code.as_str().strip_prefix(NAMESPACE);
            assert!(
                name.is_some_and(|name| !name.is_empty()
                    && name.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_')),
                "{code} is not a snake-case name under {NAMESPACE}"
            );
            assert!(
                Code::ALL
                    .iter()
                    .all(|refusal| refusal.as_str() != code.as_str()),
                "{code} is also a refusal code"
            );
        }
    }
}
