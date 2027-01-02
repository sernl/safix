//! The definition a value was minted under, recorded beside the tree.
//!
//! A generated value carries nothing saying which declaration produced it, so a
//! later edit to that declaration is invisible: the value in the file is a
//! function of a generator that no longer exists, and reads exactly like a value
//! the current one would produce. This module is the record that makes the
//! difference detectable — a digest of the generator's declaration, written in
//! the same commit as the value, read back by [`crate::check`].
//!
//! # Where the record sits, and who decides
//!
//! This module does not decide. The record's path arrives on
//! [`crate::model::Placement::definition_record`], computed by the resolver
//! from `flake.safix.storage.generatorRecords` exactly as the ciphertext and
//! public paths are computed from their own roots, so the layout has one
//! implementation rather than one here and one in `resolve.nix` that can
//! disagree about where a record is. Under the default root that reads
//!
//! ```text
//! state/safix/definitions/<user>/<name>
//! state/safix/definitions/shared/<audience>/<name>
//! ```
//!
//! but the spelling is the consumer's, and nothing in this crate may assume
//! it. What is still guaranteed is that the record is under the
//! generator-record root and under neither of the other two: the three roots
//! are refused at evaluation if any pair overlaps, which holds for every
//! configuration rather than for three literals that happen not to collide.
//!
//! The tree is separate from the other two because each of the three holds a
//! different proposition. The encrypted root means everything under it is
//! ciphertext, without qualification, because that is what a backup rule, a
//! sync exclusion and a reviewer all apply to it. The plaintext-output root
//! means declared public outputs a nix module reads at evaluation, and a
//! bookkeeping file there would dilute it into "plaintext things safix
//! wrote". A record is neither: it is recorded state about the tree,
//! plaintext, committed, one line per file.
//!
//! Two alternatives were refused. A reserved key inside
//! the sops document would put the record behind decryption, which would make
//! `check` decrypt in order to answer a question about declarations — the one
//! property `check` exists not to have. Deriving drift from git history needs no
//! record at all, but a refactor that moved or reformatted a declaration would
//! report drift that is not there, and renaming the defining file would hide
//! drift that is.
//!
//! # What the digest covers
//!
//! The generator record as the runtime receives it, minus the two fields that
//! cannot change what a mint does: `description`, which is a label `list` prints,
//! and `share`, which the resolver derives from the entries rather than from the
//! generator. What is left is everything that decides what a run produces — the
//! script, the tools on its `PATH`, the network grant that decides what the script
//! may reach, the prompts it asks, the dependencies it reads, the outputs it
//! writes with their secrecy, and the validation that judges a candidate. A
//! typed generator adds its type, its options with every default written out,
//! and the role each further output receives; a declaration that writes a
//! default out and one that leaves it implicit therefore record one digest.
//!
//! `network` is covered because a grant is a change to what a mint may do, not
//! only to what it happens to do. The value in the file was produced by a fragment
//! that could not reach the network; a declaration that now grants one describes a
//! mint that can, and the two are not the same mint. A record ignoring the grant
//! would call them the same and the flip would be the invisible edit this whole
//! module exists to make visible.
//!
//! An entry's on-disk `mode` is not covered, and cannot be: it is a registry
//! field belonging to the entry rather than to the generator, it does not travel
//! on [`Generator`], and it decides where a decrypted value lands rather than
//! what the mint produces.
//!
//! No value and no derivative of a value enters the record. That is what lets it
//! be committed in the clear, and the canonical form is written to make that
//! evident: everything it reads comes off the declaration.

use std::fmt::Write as _;

use crate::digest::sha256_hex;
use crate::model::{Generator, OptionValue, Placement};

/// The tag every record file begins with, naming the canonical form the digest
/// was computed over.
///
/// v1 predates the network grant and its digest cannot be compared with
/// v2. [`crate::records::Sidecar`] distinguishes it from unknown formats.
pub const FORMAT: &str = "safix-definition-v2";

/// The digest of one generator's declaration, as this format records it.
#[must_use]
pub fn digest(record: &Generator) -> String {
    sha256_hex(canonical(record).as_bytes())
}

/// The line a record file holds: the format tag, the digest, and a newline.
#[must_use]
pub fn line(record: &Generator) -> String {
    format!("{FORMAT} {}\n", digest(record))
}

/// The digest a record file records, or nothing when it records none this format
/// can read.
///
/// Check the format tag before treating an absent digest as a legacy record.
#[must_use]
pub fn recorded(text: &str) -> Option<&str> {
    let (tag, rest) = text.trim_end_matches('\n').split_once(' ')?;
    if tag != FORMAT {
        return None;
    }
    let digest = rest.trim();
    if digest.is_empty() {
        return None;
    }
    Some(digest)
}

/// Where the record for one entry lives: repository-relative when no vault
/// is declared, vault-rooted-relative when one is.
///
/// The resolver's answer, returned as given. It is not derived here and
/// cannot be: the readable form is rooted at a configured
/// `flake.safix.storage.generatorRecords` this crate never sees, and the
/// vault form is a hash nothing in `crates/safix-core` may compute.
///
/// The two shapes the resolver emits stay worth knowing about, because they
/// are what makes a shared entry's carriers agree. A shared name's record
/// is keyed by the directory its audience reads — that audience's own name,
/// joined in sorted order — so both carriers resolve one record for the one
/// value they share; keying it by the carrier would write one record per
/// carrier and then report drift for whichever of them did not mint.
/// Everything else is keyed by the entry's owner rather than by whoever
/// holds it, so that a name one person owns and another was granted has one
/// record too.
#[must_use]
pub fn record_path(placement: &Placement) -> String {
    placement.definition_record.clone()
}

/// The canonical byte form of one generator's declaration.
///
/// Every string is written with its length in front of it, so no field's content
/// can be spelled to look like the start of the next one: two declarations
/// produce one encoding only when they are equal field for field. Every
/// collection is written with its count in front, and the two maps are
/// [`std::collections::BTreeMap`]s, so the order is the declaration's own rather
/// than a hash map's.
///
/// It is one string rather than a serialisation of the record because it is read
/// by nothing: a byte form nobody parses can be written for injectivity alone,
/// and a reader is what would make its shape a compatibility surface.
fn canonical(record: &Generator) -> String {
    let mut out = String::new();
    out.push_str(FORMAT);
    out.push('\n');

    field(&mut out, "script", &record.script);
    match &record.validation {
        Some(validation) => field(&mut out, "validation", validation),
        None => out.push_str("validation absent\n"),
    }

    // Beside the two fragments it governs rather than among the collections: the
    // grant applies to the script and the validation alike, which is what it has
    // in common with them and not with a list of tool names.
    field(&mut out, "network", if record.network { "1" } else { "0" });
    if let Some(service) = &record.service {
        if let Some(policy) = record.automatic_retirement {
            retirement_fields(&mut out, policy);
        }
        service_fields(&mut out, service);
    }

    count(&mut out, "runtimeInputs", record.runtime_inputs.len());
    for input in &record.runtime_inputs {
        field(&mut out, "runtimeInput", input);
    }

    count(&mut out, "dependencies", record.dependencies.len());
    for dependency in &record.dependencies {
        field(&mut out, "dependency", dependency);
    }

    count(&mut out, "prompts", record.prompts.len());
    for (name, prompt) in &record.prompts {
        field(&mut out, "prompt", name);
        field(&mut out, "promptKind", kind_of(prompt.kind));
        field(&mut out, "promptDescription", &prompt.description);
        // Written only for a persisted prompt, so the bytes of every prompt
        // declared before `persist` existed, and every digest recorded for
        // one, are what they were. The label says which line this is, so a
        // prompt with it and one without cannot encode alike.
        if prompt.persist {
            field(&mut out, "promptPersist", "1");
        }
    }

    count(&mut out, "files", record.files.len());
    for (name, file) in &record.files {
        field(&mut out, "file", name);
        field(&mut out, "fileSecret", if file.secret { "1" } else { "0" });
    }

    // A typed generator's type, its options with every default written out,
    // and the role each further output receives. Appended only when a type is
    // set, so a script generator's bytes — and every digest recorded for one —
    // are what they were before typed generators existed. The files count
    // above says where a script generator's encoding ends, so nothing here can
    // be mistaken for part of one.
    if let Some(kind) = record.kind {
        field(&mut out, "type", kind.as_str());
        count(&mut out, "options", record.options.len());
        for (name, value) in &record.options {
            field(&mut out, "option", name);
            match value {
                OptionValue::Bool(on) => field(&mut out, "optionBool", if *on { "1" } else { "0" }),
                OptionValue::Int(number) => field(&mut out, "optionInt", &number.to_string()),
                OptionValue::Str(text) => field(&mut out, "optionStr", text),
                OptionValue::List(items) => {
                    count(&mut out, "optionList", items.len());
                    for item in items {
                        field(&mut out, "optionItem", item);
                    }
                }
            }
        }
        let roles: Vec<(&String, &String)> = record
            .files
            .iter()
            .filter_map(|(name, file)| file.output.as_ref().map(|role| (name, role)))
            .collect();
        count(&mut out, "roles", roles.len());
        for (name, role) in roles {
            field(&mut out, "roleFile", name);
            field(&mut out, "role", role);
        }
    }

    out
}

fn service_fields(out: &mut String, service: &crate::model::Service) {
    if let Some(verify) = &service.verify {
        field(out, "service.verify", verify);
    }
    if let Some(client) = service.client {
        field(out, "service.type", client.name());
    }
    if let Some(db) = &service.database {
        field(out, "service.host", &db.host);
        field(out, "service.port", &db.port.to_string());
        field(out, "service.name", db.name.as_deref().unwrap_or_default());
        field(
            out,
            "service.account",
            db.account.as_deref().unwrap_or_default(),
        );
        field(
            out,
            "service.administrator",
            db.administrator.as_deref().unwrap_or_default(),
        );
        for login in &db.logins {
            field(out, "service.login", login);
        }
    }
    field(
        out,
        "service.change",
        service.change.as_deref().unwrap_or_default(),
    );
    field(
        out,
        "service.retire",
        service.retire.as_deref().unwrap_or_default(),
    );
    field(
        out,
        "service.unattended",
        if service.unattended { "1" } else { "0" },
    );
    field(
        out,
        "service.network",
        if service.network { "1" } else { "0" },
    );
    count(out, "service.runtimeInputs", service.runtime_inputs.len());
    for input in &service.runtime_inputs {
        field(out, "service.runtimeInput", input);
    }
    for authority in &service.uses {
        field(out, "service.uses", authority);
    }
    if let Some(create) = &service.create {
        field(out, "service.create", create);
    }
}

fn retirement_fields(out: &mut String, policy: crate::model::AutomaticRetirement) {
    field(
        out,
        "service.automaticRetirementSeconds",
        &policy.after_seconds.to_string(),
    );
    field(
        out,
        "service.machineStoresOnly",
        if policy.machine_stores_only { "1" } else { "0" },
    );
    field(
        out,
        "service.readersReopenFile",
        if policy.readers_reopen_file { "1" } else { "0" },
    );
}

/// One named string, length-prefixed.
fn field(out: &mut String, name: &str, value: &str) {
    let _ = writeln!(out, "{name} {} {value}", value.len());
}

/// One collection's element count.
fn count(out: &mut String, name: &str, many: usize) {
    let _ = writeln!(out, "{name} {many}");
}

/// A prompt's kind, as the canonical form spells it: its declared word, read
/// off [`crate::model::PromptKind::TABLE`]. A kind's word is part of its
/// declaration, so the digest moving with it is the digest working.
fn kind_of(kind: crate::model::PromptKind) -> &'static str {
    kind.as_str()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{FORMAT, canonical, digest, line, record_path, recorded};
    use crate::model::{Generator, Placement};

    /// The declaration every case below perturbs one field of, as the resolver
    /// emits it.
    fn document() -> serde_json::Value {
        json!({
            "dependencies": ["base-pub"],
            "description": "a token",
            "files": { "api-token-pub": { "secret": false } },
            "prompts": { "seed": { "type": "hidden", "description": "the seed" } },
            "network": false,
            "runtimeInputs": ["coreutils", "openssl"],
            "script": "printf '%s' fixture > \"$out/api-token\"",
            "share": false,
            "validation": "test -s /dev/stdin",
        })
    }

    fn generator() -> Generator {
        serde_json::from_value(document()).expect("the fixture is the shape the resolver emits")
    }

    /// The digest of the record with one field replaced by this JSON value.
    fn with(field: &str, value: serde_json::Value) -> String {
        let mut perturbed = document();
        perturbed
            .as_object_mut()
            .expect("the fixture is an object")
            .insert(field.to_owned(), value);
        let record: Generator =
            serde_json::from_value(perturbed).expect("the perturbation is still the schema");
        digest(&record)
    }

    /// Every field the digest claims to cover moves it.
    ///
    /// One case per field of the canonical form, because the failure this is
    /// written against is a field silently left out: the encoding would still be
    /// injective over what it did read, and an edit to the omitted field would
    /// read as no edit at all.
    #[test]
    fn an_edit_to_each_covered_field_changes_the_digest() {
        let base = digest(&generator());

        assert_ne!(
            base,
            with("script", json!("printf '%s' other > \"$out/api-token\""))
        );
        assert_ne!(base, with("runtimeInputs", json!(["coreutils"])));
        assert_ne!(base, with("runtimeInputs", json!(["openssl", "coreutils"])));
        assert_ne!(base, with("network", json!(true)));
        assert_ne!(base, with("dependencies", json!([])));
        assert_ne!(base, with("validation", json!(null)));
        assert_ne!(base, with("validation", json!("test -n /dev/stdin")));
        assert_ne!(
            base,
            with(
                "prompts",
                json!({ "seed": { "type": "line", "description": "the seed" } })
            )
        );
        assert_ne!(
            base,
            with(
                "prompts",
                json!({ "seed": { "type": "hidden", "description": "a seed" } })
            )
        );
        assert_ne!(
            base,
            with(
                "prompts",
                json!({ "salt": { "type": "hidden", "description": "the seed" } })
            )
        );
        assert_ne!(
            base,
            with(
                "prompts",
                json!({ "seed": { "type": "multiline-hidden", "description": "the seed" } })
            )
        );
        assert_ne!(
            base,
            with(
                "prompts",
                json!({ "seed": { "type": "hidden", "description": "the seed", "persist": true } })
            )
        );
        assert_ne!(base, with("files", json!({})));
        assert_ne!(
            base,
            with("files", json!({ "api-token-pub": { "secret": true } }))
        );
        assert_ne!(
            base,
            with("files", json!({ "api-token-key": { "secret": false } }))
        );
    }

    /// The two fields the digest deliberately does not cover.
    ///
    /// A description is a label `list` prints and a `share` is derived by the
    /// resolver from the entries, so neither changes what a mint does. Asserted
    /// rather than left implicit: it is the half of the coverage claim that says
    /// what a regeneration is *not* asked for.
    #[test]
    fn the_two_uncovered_fields_leave_the_digest_alone() {
        let base = digest(&generator());
        assert_eq!(base, with("description", json!("a different label")));
        assert_eq!(base, with("description", json!(null)));
        assert_eq!(base, with("share", json!(true)));
    }

    /// A prompt that does not persist digests as it did before `persist`
    /// existed, so a release that adds the field asks for no regeneration of
    /// anything declared without it.
    ///
    /// Pinned to the digest of the canonical form written out by hand without a
    /// `promptPersist` line, so a form that wrote the field for every prompt
    /// turns this red.
    #[test]
    fn a_prompt_that_does_not_persist_digests_as_before() {
        let explicit = with(
            "prompts",
            json!({ "seed": { "type": "hidden", "description": "the seed", "persist": false } }),
        );
        assert_eq!(digest(&generator()), explicit);
        let text = canonical(&generator());
        assert!(!text.contains("promptPersist"));
        assert!(text.contains(
            "prompts 1\nprompt 4 seed\npromptKind 6 hidden\npromptDescription 8 the seed\nfiles 1\n"
        ));
    }

    /// A tag selects which run a generator joins and changes nothing it mints,
    /// so tagging or retagging a generator asks for no regeneration.
    #[test]
    fn tags_leave_the_digest_alone() {
        let base = digest(&generator());
        assert_eq!(base, with("tags", json!(["tls"])));
        assert_eq!(base, with("tags", json!(["tls", "web"])));
    }

    /// Two reads of one declaration agree, which is what makes a mismatch mean
    /// an edit rather than a rerun.
    #[test]
    fn one_declaration_digests_the_same_twice() {
        assert_eq!(digest(&generator()), digest(&generator()));
        assert_eq!(digest(&generator()).len(), 64);
    }

    /// No field's content can be spelled to look like the next field.
    ///
    /// Without the lengths, a script ending in what reads as the start of the
    /// validation line would collide with a declaration that really is split
    /// that way. The two records here differ only in where one boundary falls.
    #[test]
    fn a_field_boundary_cannot_be_forged_from_inside_a_field() {
        let left = digest(&{
            let mut record = generator();
            record.script = "a".to_owned();
            record.dependencies = vec!["bc".to_owned()];
            record
        });
        let right = digest(&{
            let mut record = generator();
            record.script = "a".to_owned();
            record.dependencies = vec!["b".to_owned(), "c".to_owned()];
            record
        });
        assert_ne!(left, right);
    }

    /// The canonical form quotes no value, and there is none in it to quote.
    ///
    /// The generator's own fields are the only thing that reaches it, which is
    /// asserted here by reading the form itself: every line's content comes off
    /// the declaration above.
    #[test]
    fn the_canonical_form_is_the_declaration_and_the_format_tag() {
        let text = canonical(&generator());
        assert!(text.starts_with(FORMAT));
        assert!(text.contains("script 38 printf '%s' fixture > \"$out/api-token\""));
        assert!(text.contains("promptKind 6 hidden"));
        assert!(text.contains("fileSecret 1 0"));
        assert!(text.contains("runtimeInputs 2"));
        assert!(text.contains("network 1 0"));
    }

    /// The grant, and the tag that moved with it.
    ///
    /// One case says the two grants digest apart, which is the coupling this
    /// version exists for: a generator that gains the network describes a mint
    /// that may do something the recorded one could not, so the record has to
    /// move. The other says the tag names v2 and that a v1 record is not read,
    /// which is what keeps every value minted before this from reading as
    /// drifted.
    #[test]
    fn the_network_grant_is_covered_and_the_tag_moved_with_it() {
        let confined = digest(&generator());
        let granted = with("network", json!(true));
        assert_ne!(
            confined, granted,
            "a generator gaining the network digests the same as one without it"
        );

        assert_eq!(FORMAT, "safix-definition-v2");
        assert!(line(&generator()).starts_with("safix-definition-v2 "));
        assert_eq!(
            recorded(&format!("safix-definition-v1 {confined}\n")),
            None,
            "a record written before the grant was covered is read as this version's"
        );
    }

    /// The record file's own line: the tag, one space, the digest, one newline.
    #[test]
    fn a_record_line_round_trips_through_the_reader() {
        let record = generator();
        let text = line(&record);
        assert_eq!(text, format!("{FORMAT} {}\n", digest(&record)));
        assert_eq!(recorded(&text), Some(digest(&record).as_str()));
    }

    /// What the reader says nothing about.
    #[test]
    fn a_record_this_format_cannot_read_records_nothing() {
        assert_eq!(recorded(""), None);
        assert_eq!(recorded("\n"), None);
        assert_eq!(recorded("safix-definition-v1 abc\n"), None);
        assert_eq!(recorded("safix-definition-v3 abc\n"), None);
        assert_eq!(recorded("abc\n"), None);
        assert_eq!(recorded("safix-definition-v2 \n"), None);
        assert_eq!(recorded("safix-definition-v2 abc"), Some("abc"));
    }

    /// A placement as the resolver emits one with no vault declared: the
    /// definition record is the readable path it computed from
    /// `flake.safix.storage.generatorRecords`, and every `logical*` field
    /// is `null`.
    fn placement(record: &str, owner: &str, shared: bool) -> Placement {
        serde_json::from_value(json!({
            "file": "secrets/safix/users/alice/secrets.yaml", "key": "k",
            "origin": "private", "owner": owner, "shared": shared,
            "generator": null, "public": null,
            "definitionRecord": record,
            "logicalFile": null, "logicalKey": null, "logicalPublic": null,
            "logicalRecord": null,
            "stampRecord": format!("{record}.stamps"),
            "logicalStamp": null,
            "rotation": null,
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    /// A placement in vault mode: `file` and `key` are already the opaque
    /// forms `resolve.nix` computes, `definitionRecord` is the opaque record
    /// path computed alongside them, and `logicalRecord` is the readable
    /// path that one was hashed from.
    fn vault_placement(
        owner: &str,
        shared: bool,
        opaque_record: &str,
        logical_record: &str,
    ) -> Placement {
        serde_json::from_value(json!({
            "file": "secrets/1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b.yaml",
            "key": "k", "origin": "private", "owner": owner, "shared": shared,
            "generator": null, "public": null,
            "definitionRecord": opaque_record,
            "logicalFile": "secrets/safix/users/alice/secrets.yaml",
            "logicalKey": "api-token", "logicalPublic": null,
            "logicalRecord": logical_record,
            "stampRecord": format!("{opaque_record}-stamps"),
            "logicalStamp": format!("{logical_record}.stamps"),
            "rotation": null,
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    /// `record_path` answers with the record the resolver emitted, byte for
    /// byte, and never with anything it derived itself.
    ///
    /// Every case below carries `owner` and `shared` values a derivation
    /// would have keyed on, set so that a reconstructed answer could not
    /// coincide with the emitted one: the renamed-root case spells a root
    /// this crate has never heard of, and the vault case spells a hash it
    /// may not compute.
    #[test]
    fn a_record_path_is_the_resolvers_own_answer() {
        // A private entry, keyed by its owner under the default root.
        assert_eq!(
            record_path(&placement(
                "state/safix/definitions/alice/api-token",
                "alice",
                false
            )),
            "state/safix/definitions/alice/api-token"
        );

        // A shared entry: the resolver emits one record keyed by the
        // audience both carriers read, so each carrier's own placement
        // carries the same string and the two agree without either side
        // deriving it.
        for owner in ["alice", "bob"] {
            assert_eq!(
                record_path(&placement(
                    "state/safix/definitions/shared/alice,bob/fleet-token",
                    owner,
                    true
                )),
                "state/safix/definitions/shared/alice,bob/fleet-token"
            );
        }

        // A renamed `generatorRecords` root: nothing here knows the
        // spelling, which is the whole reason the path is carried rather
        // than rebuilt.
        assert_eq!(
            record_path(&placement(
                ".safix/generator-records/alice/api-token",
                "alice",
                false
            )),
            ".safix/generator-records/alice/api-token"
        );
    }

    /// In vault mode the emitted record is the opaque one, returned as
    /// given: `crates/safix-core` computes no hash, and the
    /// opaque `file`'s flat directory carries no audience anything could
    /// have keyed on instead.
    #[test]
    fn a_vault_mode_record_path_is_the_nix_supplied_opaque_path() {
        let opaque = "state/9f2c6c9e4d9b1c3a2e7f0a5b6c8d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d";
        let shared_opaque =
            "state/2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";

        assert_eq!(
            record_path(&vault_placement(
                "alice",
                false,
                opaque,
                "state/safix/definitions/alice/api-token"
            )),
            opaque
        );

        for owner in ["alice", "bob"] {
            assert_eq!(
                record_path(&vault_placement(
                    owner,
                    true,
                    shared_opaque,
                    "state/safix/definitions/shared/alice,bob/wifi-psk"
                )),
                shared_opaque
            );
        }
    }

    /// The digest of the fixture as it stood before typed generators existed,
    /// computed from the canonical form by hand and pinned, so an edit that
    /// moves a script generator's digest is caught however it is made.
    #[test]
    fn a_script_generator_digest_is_unchanged() {
        assert_eq!(
            digest(&generator()),
            "73b0b7d194f02ceded829cfde196ebed2fbf8caf06385fe20fc4f4eff061138d"
        );
    }

    fn typed(options: serde_json::Value, files: serde_json::Value) -> Generator {
        let mut record = json!({
            "dependencies": [],
            "description": null,
            "prompts": {},
            "network": false,
            "runtimeInputs": ["coreutils"],
            "script": "",
            "share": false,
            "validation": null,
            "type": "password",
        });
        if let Some(fields) = record.as_object_mut() {
            fields.insert("files".to_owned(), files);
            fields.insert("options".to_owned(), options);
        }
        serde_json::from_value(record).expect("a typed generator is the schema")
    }

    #[test]
    fn changing_an_option_changes_the_digest() {
        let base = digest(&typed(
            json!({ "length": 32, "charset": "alphanumeric" }),
            json!({}),
        ));
        assert_ne!(
            base,
            digest(&typed(
                json!({ "length": 40, "charset": "alphanumeric" }),
                json!({})
            ))
        );
        assert_ne!(
            base,
            digest(&typed(
                json!({ "length": 32, "charset": "ascii" }),
                json!({})
            ))
        );
        let mut other = typed(
            json!({ "length": 32, "charset": "alphanumeric" }),
            json!({}),
        );
        other.kind = Some(crate::model::TypedKind::Passphrase);
        assert_ne!(base, digest(&other));
    }

    #[test]
    fn an_explicit_default_does_not() {
        use crate::model::TypedKind;
        use crate::typed::options::effective;
        let implicit = effective(TypedKind::Password, &std::collections::BTreeMap::new()).unwrap();
        let explicit: std::collections::BTreeMap<_, _> = [
            ("length".to_owned(), crate::model::OptionValue::Int(32)),
            (
                "charset".to_owned(),
                crate::model::OptionValue::Str("alphanumeric".into()),
            ),
        ]
        .into_iter()
        .collect();
        let explicit = effective(TypedKind::Password, &explicit).unwrap();
        let mut one = typed(json!({}), json!({}));
        one.options = implicit;
        let mut two = typed(json!({}), json!({}));
        two.options = explicit;
        assert_eq!(digest(&one), digest(&two));
    }

    #[test]
    fn a_role_is_covered() {
        let options = json!({ "length": 32, "charset": "alphanumeric" });
        let public = typed(
            options.clone(),
            json!({ "half": { "secret": false, "output": "public" } }),
        );
        let other = typed(
            options,
            json!({ "half": { "secret": false, "output": "recipient" } }),
        );
        assert_ne!(digest(&public), digest(&other));
    }
}
