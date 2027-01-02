//! `check --json`: the findings, each with its stable code, and the account of
//! every entry.

use safix_core::declared::Declared;
use serde::Serialize;
use serde_json::{Map, Value, json};

use safix_core::check::{Finding, Mint};
use safix_core::model::Holders;

use super::Envelope;
use super::context::Declaration;
use super::explain::Entry;

/// The schema a `check` document names.
pub const SCHEMA: &str = "check/1";

/// A whole `check` report.
#[derive(Debug, Serialize)]
pub struct Document {
    /// The envelope.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// The one person the report was narrowed to, if any.
    pub user: Option<String>,
    /// Where the declarations came from.
    pub declaration: Declaration,
    /// The selected profile.
    pub profile: String,
    /// Every finding, in report order.
    pub findings: Vec<Value>,
    /// What every held entry resolved to.
    pub entries: Vec<Entry>,
    /// What each declared recovery key can open.
    #[serde(rename = "recoveryKeys", skip_serializing_if = "Vec::is_empty")]
    pub recovery_keys: Vec<super::recovery::RecoveryKey>,
}

impl Document {
    /// The document for one run's findings and account.
    #[must_use]
    pub fn new(
        user: Option<String>,
        declaration: Declaration,
        profile: String,
        findings: &[Finding],
        entries: Vec<Entry>,
    ) -> Self {
        let declared = declaration.declared();
        Self {
            findings: findings.iter().map(|one| finding(one, &declared)).collect(),
            envelope: Envelope::new(SCHEMA, !findings.iter().any(Finding::fails)),
            user,
            declaration,
            profile,
            entries,
            recovery_keys: Vec::new(),
        }
    }

    /// The document naming what each recovery key can open.
    #[must_use]
    pub fn with_recovery_keys(mut self, opened: &[safix_core::recovery::Opened]) -> Self {
        self.recovery_keys = super::recovery::keys(opened);
        self
    }
}

fn mint(mint: &Mint) -> Value {
    json!({
        "carrier": mint.carrier,
        "name": mint.name,
        "generated": mint.generated,
    })
}

fn mints(mints: &[Mint]) -> Value {
    Value::Array(mints.iter().map(mint).collect())
}

fn holders(holders: &Holders) -> Value {
    json!({ "named": holders.named, "orphaned": holders.orphaned })
}

/// One finding: its code, whether it fails the run, the remedy lines the prose
/// prints for it, and its own fields.
///
/// A variant this release does not know reaches the last arm and is written
/// with the three common fields alone, which is what the schema's shape for an
/// unknown code accepts; the unit test below and the schema check make that arm
/// unreachable in a release.
#[must_use]
pub fn finding(finding: &Finding, declared: &Declared) -> Value {
    let fields = audience_fields(finding)
        .or_else(|| entry_fields(finding))
        .or_else(|| contract_fields(finding))
        .unwrap_or_else(|| json!({}));
    let mut object = Map::new();
    object.insert(String::from("code"), Value::from(finding.code().as_str()));
    object.insert(String::from("fails"), Value::from(finding.fails()));
    object.insert(
        String::from("remedies"),
        Value::from(crate::render::remedies(finding, declared)),
    );
    if let Value::Object(own) = fields {
        object.extend(own);
    }
    Value::Object(object)
}

/// The fields of a finding about a policy, a file's recipients or a shared
/// entry's audience.
fn audience_fields(finding: &Finding) -> Option<Value> {
    Some(match finding {
        Finding::SignatureInvalid { reason } => json!({"reason": reason}),
        Finding::PolicyMissing | Finding::PolicyDiffers | Finding::VaultGitignoreMissing => {
            json!({})
        }
        Finding::UngovernableExtra { file }
        | Finding::RecipientRosterUnverifiable { file }
        | Finding::VaultCommitDiffers { file }
        | Finding::VaultRelocationPending { file } => json!({ "file": file }),
        Finding::RecipientTagDrift {
            file,
            missing,
            extra,
            duplicate,
            narrowed,
            mints: minted,
        } => json!({
            "file": file,
            "missing": missing,
            "extra": extra,
            "duplicate": duplicate,
            "narrowed": holders(narrowed),
            "mints": mints(minted),
        }),
        Finding::RecipientRosterTagMatched { file, matched } => {
            json!({ "file": file, "matched": matched })
        }
        Finding::AgeAudienceChanged { file, record } => {
            json!({ "file": file, "record": record })
        }
        Finding::RecipientDrift {
            file,
            extra,
            missing,
            narrowed,
            mints: minted,
        } => json!({
            "file": file,
            "extra": extra,
            "missing": missing,
            "narrowed": holders(narrowed),
            "mints": mints(minted),
        }),
        Finding::SharedStrayMigration {
            name,
            audience_file,
            stray_file,
            key,
            mint: minted,
        } => json!({
            "name": name,
            "audienceFile": audience_file,
            "strayFile": stray_file,
            "key": key,
            "mint": mint(minted),
        }),
        Finding::SharedStrayRevocation {
            name,
            audience_file,
            stray_file,
            key,
            named,
            orphaned,
            mint: minted,
        } => json!({
            "name": name,
            "audienceFile": audience_file,
            "strayFile": stray_file,
            "key": key,
            "named": named,
            "orphaned": orphaned,
            "mint": mint(minted),
        }),
        _ => return None,
    })
}

/// The fields of a finding about one entry's value, its generator or its
/// deadline.
///
/// A variant this release does not know reaches no arm and is written
/// with the three common fields alone.
fn entry_fields(finding: &Finding) -> Option<Value> {
    Some(match finding {
        Finding::ValuelessName {
            user,
            name,
            file,
            generated,
        } => json!({ "user": user, "name": name, "file": file, "generated": generated }),
        Finding::ValuelessPublic {
            user,
            name,
            file,
            generator,
        } => json!({ "user": user, "name": name, "file": file, "generator": generator }),
        Finding::UnclaimedValue {
            file,
            key,
            output: None,
        } => json!({ "file": file, "key": key }),
        Finding::UnclaimedValue {
            file,
            key,
            output: Some(copy),
        } => json!({
            "file": file,
            "key": key,
            "publicOutput": { "name": copy.name, "file": copy.plaintext },
        }),
        Finding::StrandedValue {
            file,
            in_vault,
            entries,
            beyond,
            mints: minted,
        } => json!({
            "file": file,
            "inVault": in_vault,
            "entries": entries,
            "beyond": holders(beyond),
            "mints": mints(minted),
        }),
        Finding::StorageRootUnwalkable { root, at, in_vault } => {
            json!({ "root": root, "at": at, "inVault": in_vault })
        }
        Finding::GeneratedOrphan { file, in_vault } => {
            json!({ "file": file, "inVault": in_vault })
        }
        Finding::DefinitionDrift {
            user,
            name,
            generator,
            record,
        } => json!({ "user": user, "name": name, "generator": generator, "record": record }),
        Finding::DerivedValueStale {
            user,
            generator,
            dependency,
            record,
        } => json!({
            "user": user,
            "generator": generator,
            "dependency": dependency,
            "record": record,
        }),
        Finding::RotationPending { user, name } | Finding::Exposed { user, name, .. } => {
            json!({ "user": user, "name": name })
        }
        Finding::RotationUpcoming {
            user,
            name,
            remaining_seconds,
            expires,
        } => json!({
            "user": user, "name": name, "remainingSeconds": remaining_seconds, "expires": expires,
        }),
        Finding::Expired {
            user,
            name,
            expires,
        } => json!({ "user": user, "name": name, "expires": expires }),
        Finding::RotationDue {
            user,
            name,
            policy,
            overdue_seconds,
            generator,
        } => json!({
            "user": user,
            "name": name,
            "policy": policy,
            "overdueSeconds": overdue_seconds,
            "generator": generator,
        }),
        _ => return None,
    })
}

/// The fields of a finding about the selected profile's contract, or about the
/// tools a run under a declaration file found.
fn contract_fields(finding: &Finding) -> Option<Value> {
    Some(match finding {
        Finding::ValuelessOptional {
            user,
            name,
            file,
            profile,
            defaulted,
        } => json!({
            "user": user,
            "name": name,
            "file": file,
            "profile": profile,
            "defaulted": defaulted,
        }),
        Finding::RestsOnFallback {
            user,
            name,
            file,
            fallback,
        } => json!({
            "user": user,
            "name": name,
            "file": file,
            "fallback": fallback
                .iter()
                .map(|store| json!({ "target": store.target, "mapping": store.mapping }))
                .collect::<Vec<_>>(),
        }),
        Finding::PresenceUnsatisfied {
            profile,
            group,
            mode,
            members,
            present,
        } => json!({
            "profile": profile,
            "group": group,
            "mode": mode,
            "members": members,
            "present": present,
        }),
        Finding::ToolResolvedFromPath { tool, variable } => {
            json!({ "tool": tool, "variable": variable })
        }
        Finding::MachinePending { machine, files } => {
            json!({ "machine": machine, "files": files })
        }
        Finding::InitrdIdentityMissing { machine, name, identity } => {
            json!({ "machine": machine, "name": name, "identity": identity })
        }
        Finding::AskedEachRun {
            profile,
            name,
            variable,
        } => json!({ "profile": profile, "name": name, "variable": variable }),
        _ => return recovery_fields(finding),
    })
}

/// The fields of a finding about a recovery key.
fn recovery_fields(finding: &Finding) -> Option<Value> {
    Some(match finding {
        Finding::RecoveryKeyUnused { key, note } => json!({ "key": key, "note": note }),
        Finding::RecoveryKeyPending {
            file,
            keys,
            entries,
        } => json!({ "file": file, "keys": keys, "entries": entries }),
        Finding::RecoveryAudienceChanged {
            user,
            name,
            file,
            old_file,
            old_key,
            added,
            removed,
            written,
            old_file_in_use,
            mint: minted,
        } => json!({
            "user": user,
            "name": name,
            "file": file,
            "oldFile": old_file,
            "oldKey": old_key,
            "added": added,
            "removed": removed,
            "written": written,
            "oldFileInUse": old_file_in_use,
            "mint": mint(minted),
        }),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use safix_core::check::{FindingCode, PublicCopy};

    fn text(value: &str) -> String {
        value.to_owned()
    }

    fn minted() -> Mint {
        Mint {
            carrier: text("alice"),
            name: text("api-token"),
            generated: true,
        }
    }

    fn narrowed() -> Holders {
        Holders {
            named: vec![text("bob")],
            orphaned: vec![text("age1orphan")],
        }
    }

    /// One finding of every variant the library declares.
    fn every_variant() -> Vec<Finding> {
        let file = text("secrets/safix/users/alice/secrets.yaml");
        let mut findings = vec![
            Finding::PolicyMissing,
            Finding::PolicyDiffers,
            Finding::UngovernableExtra { file: file.clone() },
            Finding::RecipientRosterUnverifiable {
                file: text("secrets/raw.age"),
            },
            Finding::RecipientTagDrift {
                file: text("secrets/raw.age"),
                missing: vec![text("ssh-ed25519 AAAAmissing")],
                extra: vec![text("ssh-ed25519 Ab3dEf")],
                duplicate: Vec::new(),
                narrowed: narrowed(),
                mints: vec![minted()],
            },
            Finding::RecipientRosterTagMatched {
                file: text("secrets/raw.age"),
                matched: 2,
            },
            Finding::AgeAudienceChanged {
                file: text("secrets/raw.age"),
                record: text("state/safix/definitions/alice/raw.audience"),
            },
            Finding::RecipientDrift {
                file: file.clone(),
                extra: vec![text("age1extra")],
                missing: vec![text("age1missing")],
                narrowed: narrowed(),
                mints: vec![minted()],
            },
            Finding::SharedStrayMigration {
                name: text("shared-token"),
                audience_file: file.clone(),
                stray_file: text("secrets/old.yaml"),
                key: text("shared-token"),
                mint: minted(),
            },
            Finding::SharedStrayRevocation {
                name: text("shared-token"),
                audience_file: file.clone(),
                stray_file: text("secrets/old.yaml"),
                key: text("shared-token"),
                named: vec![text("bob")],
                orphaned: vec![text("age1orphan")],
                mint: minted(),
            },
        ];
        findings.extend(entry_variants(&file));
        findings
    }

    /// The variants about one entry's value, generator, deadline or contract.
    fn entry_variants(file: &str) -> Vec<Finding> {
        let mut variants = vec![
            Finding::ValuelessName {
                user: text("alice"),
                name: text("api-token"),
                file: text(file),
                generated: false,
            },
            Finding::ValuelessPublic {
                user: text("alice"),
                name: text("wg-public"),
                file: text("public/safix/users/alice/wg-public/value"),
                generator: text("wg-private"),
            },
            Finding::UnclaimedValue {
                file: text(file),
                key: text("wg-public"),
                output: Some(PublicCopy {
                    name: text("wg-public"),
                    plaintext: text("public/safix/users/alice/wg-public/value"),
                }),
            },
            Finding::StrandedValue {
                file: text("secrets/safix/shared/alice,bob/secrets.yaml"),
                in_vault: false,
                entries: vec![text("api-token")],
                beyond: narrowed(),
                mints: vec![minted()],
            },
            Finding::StorageRootUnwalkable {
                root: text("secrets/safix"),
                at: text("secrets"),
                in_vault: false,
            },
            Finding::GeneratedOrphan {
                file: text("state/safix/definitions/carol/api-token.stamps"),
                in_vault: false,
            },
            Finding::DefinitionDrift {
                user: text("alice"),
                name: text("db-hash"),
                generator: text("db-hash"),
                record: text("state/safix/definitions/alice/db-hash"),
            },
            Finding::DerivedValueStale {
                user: text("alice"),
                generator: text("db-hash"),
                dependency: text("db-password"),
                record: text("state/safix/definitions/alice/db-password.stamps"),
            },
            Finding::RotationUpcoming {
                user: text("alice"),
                name: text("api-token"),
                remaining_seconds: 60,
                expires: None,
            },
            Finding::Expired {
                user: text("alice"),
                name: text("api-token"),
                expires: text("2001-01-01"),
            },
            Finding::RotationDue {
                user: text("alice"),
                name: text("api-token"),
                policy: text("monthly"),
                overdue_seconds: 86_400,
                generator: false,
            },
            Finding::RotationPending {
                user: text("alice"),
                name: text("api-token"),
            },
            Finding::Exposed {
                user: text("alice"),
                name: text("api-token"),
                remedy: text("safix set alice api-token"),
            },
            Finding::SignatureInvalid {
                reason: text("Restore secrets/db.yaml."),
            },
            Finding::VaultGitignoreMissing,
            Finding::VaultCommitDiffers {
                file: text("vault"),
            },
            Finding::VaultRelocationPending {
                file: text("secrets/safix/users/alice/secrets.yaml"),
            },
        ];
        variants.extend(delivery_variants(file));
        variants
    }

    /// Every finding a delivery, a recovery key or a pending machine adds.
    fn delivery_variants(file: &str) -> Vec<Finding> {
        vec![
            Finding::ValuelessOptional {
                user: text("alice"),
                name: text("log_level--production"),
                file: text(file),
                profile: text("production"),
                defaulted: true,
            },
            Finding::RestsOnFallback {
                user: text("alice"),
                name: text("api-token"),
                file: text(file),
                fallback: vec![safix_core::model::Fallback {
                    target: text("openbao"),
                    mapping: text("token"),
                }],
            },
            Finding::PresenceUnsatisfied {
                profile: text("default"),
                group: text("forge"),
                mode: "at_least_one",
                members: vec![text("github_token"), text("gitlab_token")],
                present: Vec::new(),
            },
            Finding::ToolResolvedFromPath {
                tool: "sops",
                variable: "SAFIX_SOPS",
            },
            Finding::RecoveryKeyUnused {
                key: text("offsite"),
                note: text("in the safe deposit box"),
            },
            Finding::RecoveryKeyPending {
                file: text("secrets/safix/shared/alice,offsite/secrets.yaml"),
                keys: vec![text("offsite")],
                entries: vec![text("production-db")],
            },
            Finding::RecoveryAudienceChanged {
                user: text("alice"),
                name: text("production-db"),
                file: text("secrets/safix/shared/alice,offsite/secrets.yaml"),
                old_file: text("secrets/safix/users/alice/secrets.yaml"),
                old_key: text("production-db"),
                added: vec![text("offsite")],
                removed: Vec::new(),
                written: false,
                old_file_in_use: true,
                mint: minted(),
            },
            Finding::MachinePending {
                machine: text("web"),
                files: vec![text("secrets/safix/shared/alice,web/secrets.yaml")],
            },
            Finding::InitrdIdentityMissing {
                machine: text("web"),
                name: text("unlock"),
                identity: text("early"),
            },
            Finding::AskedEachRun {
                profile: text("default"),
                name: text("otp"),
                variable: text("OTP"),
            },
        ]
    }

    #[test]
    fn every_finding_variant_has_a_wire_shape() {
        let findings = every_variant();
        let built: Vec<FindingCode> = findings.iter().map(Finding::code).collect();
        assert_eq!(
            built,
            FindingCode::ALL,
            "the variants built here are not the library's, in its order"
        );
        let document = Document::new(
            None,
            Declaration {
                source: "flake",
                path: text("."),
            },
            text("default"),
            &findings,
            Vec::new(),
        );
        assert!(!document.envelope.ok);
        for (value, finding) in document.findings.iter().zip(&findings) {
            assert_eq!(value["code"], finding.code().as_str());
            assert_eq!(value["fails"], finding.fails());
            assert!(value["remedies"].is_array());
        }
        super::super::corpus(SCHEMA, "every-finding", &document);
        if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
            let codes = FindingCode::ALL
                .iter()
                .fold(String::new(), |mut codes, code| {
                    codes.push_str(code.as_str());
                    codes.push('\n');
                    codes
                });
            std::fs::write(std::path::Path::new(&root).join("finding-codes.txt"), codes)
                .expect("the code list can be written");
        }
    }

    /// Under a declaration file no finding sends its reader to `flake.safix`,
    /// except one about a nix-only declaration, which cannot arise there.
    #[test]
    fn under_a_declaration_file_no_finding_names_the_flake() {
        let declared = Declared::File(text("safix.toml"));
        let undeclared = Finding::UnclaimedValue {
            file: text("secrets/safix/users/alice/secrets.yaml"),
            key: text("stray"),
            output: None,
        };
        for one in every_variant().into_iter().chain([undeclared]) {
            let rendered = crate::render::report(std::slice::from_ref(&one), &declared);
            if matches!(
                one,
                Finding::UngovernableExtra { .. } | Finding::MachinePending { .. }
            ) {
                continue;
            }
            assert!(
                !rendered.contains("flake.safix"),
                "{}:\n{rendered}",
                one.code()
            );
        }
    }

    #[test]
    fn a_note_alone_is_ok() {
        let note = [Finding::RecipientRosterTagMatched {
            file: text("secrets/raw.age"),
            matched: 1,
        }];
        let document = Document::new(
            None,
            Declaration {
                source: "flake",
                path: text("."),
            },
            text("default"),
            &note,
            Vec::new(),
        );
        assert!(document.envelope.ok);
    }
}
