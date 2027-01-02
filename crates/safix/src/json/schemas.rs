//! The committed JSON Schemas, embedded so `safix schema` prints them without
//! a repository.
//!
//! Every file under `schema/` at the repository root is named here, and the
//! test below fails when one is not, so a schema cannot be committed that the
//! command does not print.

/// Every schema the command prints, by name, with its committed bytes.
pub const SCHEMAS: &[(&str, &str)] = &[
    (
        "access-log-record",
        include_str!("../../../../schema/access-log-record.schema.json"),
    ),
    (
        "audit",
        include_str!("../../../../schema/audit.schema.json"),
    ),
    (
        "check",
        include_str!("../../../../schema/check.schema.json"),
    ),
    (
        "declaration-file",
        include_str!("../../../../schema/declaration-file.schema.json"),
    ),
    (
        "deploy",
        include_str!("../../../../schema/deploy.schema.json"),
    ),
    (
        "deploy-status",
        include_str!("../../../../schema/deploy-status.schema.json"),
    ),
    (
        "host-status",
        include_str!("../../../../schema/host-status.schema.json"),
    ),
    ("list", include_str!("../../../../schema/list.schema.json")),
    (
        "migrate-receipt",
        include_str!("../../../../schema/migrate-receipt.schema.json"),
    ),
    (
        "migration-plan",
        include_str!("../../../../schema/migration-plan.schema.json"),
    ),
    (
        "refusal",
        include_str!("../../../../schema/refusal.schema.json"),
    ),
    (
        "rotate-deploy",
        include_str!("../../../../schema/rotate-deploy.schema.json"),
    ),
    (
        "rotate-due",
        include_str!("../../../../schema/rotate-due.schema.json"),
    ),
    (
        "rotate-retire",
        include_str!("../../../../schema/rotate-retire.schema.json"),
    ),
    ("sync", include_str!("../../../../schema/sync.schema.json")),
];

/// The committed bytes of one schema.
#[must_use]
pub fn named(name: &str) -> Option<&'static str> {
    SCHEMAS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, bytes)| *bytes)
}

/// Every name, one per line, as `safix schema` lists them.
#[must_use]
pub fn listing() -> String {
    SCHEMAS
        .iter()
        .fold(String::new(), |mut listing, (name, _)| {
            listing.push_str(name);
            listing.push('\n');
            listing
        })
}

/// Every name, comma-separated, as a refusal names them.
#[must_use]
pub fn known() -> String {
    SCHEMAS
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_names_every_file_under_schema() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema");
        let mut on_disk: Vec<String> = std::fs::read_dir(&directory)
            .expect("the schema directory is readable")
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                name.strip_suffix(".schema.json").map(str::to_owned)
            })
            .collect();
        on_disk.sort_unstable();
        let registered: Vec<String> = SCHEMAS.iter().map(|(name, _)| (*name).to_owned()).collect();
        assert_eq!(registered, on_disk, "schema/ and the registry disagree");
    }

    #[test]
    fn every_schema_is_json_naming_its_own_id() {
        for (name, bytes) in SCHEMAS {
            let schema: serde_json::Value =
                serde_json::from_str(bytes).expect("a committed schema parses");
            assert_eq!(
                schema.get("$id").and_then(serde_json::Value::as_str),
                Some(format!("https://safix.invalid/schema/{name}.schema.json").as_str()),
                "{name} names another id"
            );
        }
    }
}
