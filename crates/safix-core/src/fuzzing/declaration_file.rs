//! [`crate::declaration_file`]: the `safix.toml` reader and the resolver that
//! projects it into the attributes the runtime reads.

use serde::de::DeserializeOwned;

use crate::access::Level;
use crate::declaration_file::{Declarations, Projection, parse, resolve};
use crate::model::{
    Audiences, Bitwarden, Bridge, Contract, Delegation, GeneratorPlan, GovernedFiles, Keepassxc,
    OnePassword, Pass, Placements, Recipients, RotationPolicies, Subjects,
};
use crate::nix::Attribute;

/// Whether one attribute of a projection reads as the type the runtime reads
/// it into.
fn reads_as<T: DeserializeOwned>(projection: &Projection, attribute: Attribute) {
    let read = serde_json::from_value::<T>(projection.json(attribute));
    assert!(
        read.is_ok(),
        "{} does not read as the runtime's schema: {:?}",
        attribute.as_str(),
        read.err()
    );
}

/// Run the oracle on one input.
///
/// Parsing, merging and resolving are total; and every attribute of a
/// projection the resolver produces reads, through the runtime's own
/// `deny_unknown_fields` types, as the value the runtime would read from
/// `nix eval`.
///
/// # Panics
///
/// When a projected attribute is not the runtime's schema.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let Ok(file) = parse(text) else {
        return;
    };
    let Ok(declarations) = Declarations::from_file(file) else {
        return;
    };
    let Ok(projection) = resolve(&declarations) else {
        return;
    };
    reads_as::<Placements>(&projection, Attribute::Placements);
    reads_as::<Audiences>(&projection, Attribute::Audiences);
    reads_as::<GovernedFiles>(&projection, Attribute::GovernedFiles);
    reads_as::<Recipients>(&projection, Attribute::Recipients);
    reads_as::<Delegation>(&projection, Attribute::Delegation);
    reads_as::<GeneratorPlan>(&projection, Attribute::GeneratorPlan);
    reads_as::<RotationPolicies>(&projection, Attribute::Rotation);
    reads_as::<Bridge>(&projection, Attribute::Bridge);
    reads_as::<Keepassxc>(&projection, Attribute::Keepassxc);
    reads_as::<Pass>(&projection, Attribute::Pass);
    reads_as::<Bitwarden>(&projection, Attribute::Bitwarden);
    reads_as::<OnePassword>(&projection, Attribute::OnePassword);
    reads_as::<Subjects>(&projection, Attribute::Subjects);
    reads_as::<Contract>(&projection, Attribute::Contract);
    reads_as::<Level>(&projection, Attribute::RequireReason);
    reads_as::<String>(&projection, Attribute::NameRegex);
    reads_as::<Option<String>>(&projection, Attribute::OnboardingHook);
    reads_as::<Option<String>>(&projection, Attribute::EnrollHook);
    reads_as::<bool>(&projection, Attribute::VaultDeclared);
    reads_as::<crate::target_report::Stores>(&projection, Attribute::Stores);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// The project and one user every generated file starts with.
    const HEAD: &str = "[project]\nname = \"fuzz\"\nrevision = \"1.0\"\n\n[users.alice]\n\
        recipient = \"age1fixturedeclaaa0000000000000000000000000000000000000000000000\"\n\n";

    /// One field of a declaration, from the accepted vocabulary, from the
    /// refused provider vocabulary, and with values the reader must judge.
    fn field() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("description = \"d\"".to_owned()),
            any::<bool>().prop_map(|flag| format!("required = {flag}")),
            "[a-z]{0,4}".prop_map(|text| format!("default = \"{text}\"")),
            prop_oneof![Just("string"), Just("password"), Just("int"), Just("bogus")]
                .prop_map(|kind| format!("type = \"{kind}\"")),
            any::<bool>().prop_map(|flag| format!("as_path = {flag}")),
            Just("composed = \"${API_TOKEN}-x\"".to_owned()),
            Just("providers = [\"x\"]".to_owned()),
        ]
    }

    fn declaration() -> impl Strategy<Value = String> {
        (
            "[A-Z][A-Z0-9_]{0,6}",
            proptest::collection::vec(field(), 0..4),
        )
            .prop_map(|(name, fields)| format!("{name} = {{ {} }}\n", fields.join(", ")))
    }

    proptest! {
        #![proptest_config(config("declaration_file"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_declared_profile_holds(
            profile in prop_oneof![Just("default"), Just("dev")],
            declarations in proptest::collection::vec(declaration(), 0..4),
        ) {
            let text = format!(
                "{HEAD}[profiles.{profile}]\nAPI_TOKEN = {{ description = \"t\" }}\n{}",
                declarations.concat()
            );
            oracle(text.as_bytes());
        }
    }
}
