//! [`crate::identity`]'s reader of `gpg --with-colons` key listings.

use crate::identity::{fingerprint, parse_profiles};

/// One key as a listing describes it, for the test encoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The full fingerprint.
    pub fingerprint: String,
    /// The algorithm field.
    pub algorithm: String,
    /// The capabilities field.
    pub capabilities: String,
    /// Whether the secret part is on this host.
    pub local: bool,
    /// The keygrip.
    pub grip: String,
}

/// A colon-listing record of one kind with the three fields this reader takes
/// at the positions `GnuPG`'s `doc/DETAILS` gives them: the algorithm in field 4,
/// capabilities in field 12, the secret-key marker in field 15, and a
/// fingerprint or keygrip in field 10.
fn record(kind: &str, fields: &[(usize, &str)]) -> String {
    let mut columns = vec![String::new(); 15];
    for (position, value) in fields {
        if let Some(slot) = position.checked_sub(2).and_then(|at| columns.get_mut(at)) {
            (*value).clone_into(slot);
        }
    }
    format!("{kind}:{}\n", columns.join(":"))
}

/// The listing for these primaries and their subkeys.
#[must_use]
pub fn listing(keys: &[(Key, Vec<Key>)]) -> String {
    let mut out = String::new();
    for (primary, subkeys) in keys {
        for (kind, key) in
            std::iter::once(("sec", primary)).chain(subkeys.iter().map(|key| ("ssb", key)))
        {
            out.push_str(&record(
                kind,
                &[
                    (4, &key.algorithm),
                    (12, &key.capabilities),
                    (15, if key.local { "+" } else { "" }),
                ],
            ));
            out.push_str(&record("fpr", &[(10, &key.fingerprint)]));
            out.push_str(&record("grp", &[(10, &key.grip)]));
        }
    }
    out
}

/// What the reader made of a listing, as plain keys.
fn read(text: &str) -> crate::Result<Vec<(Key, Vec<Key>)>> {
    Ok(parse_profiles(text)?
        .into_iter()
        .map(|profile| {
            let mut grips = profile.grips.into_iter();
            let primary = Key {
                fingerprint: profile.primary,
                algorithm: profile.algorithm,
                capabilities: profile.capabilities,
                local: profile.local,
                grip: grips.next().unwrap_or_default(),
            };
            let subkeys = profile
                .subkeys
                .into_iter()
                .zip(grips)
                .map(|(subkey, grip)| Key {
                    fingerprint: subkey.fingerprint,
                    algorithm: subkey.algorithm,
                    capabilities: subkey.capabilities,
                    local: subkey.local,
                    grip,
                })
                .collect();
            (primary, subkeys)
        })
        .collect())
}

/// Run the oracle on one input.
///
/// A listing the reader accepts names a valid fingerprint and a keygrip for
/// every key; and a refusal is the key-management refusal.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    match read(text) {
        Ok(keys) => {
            for (primary, subkeys) in &keys {
                for key in std::iter::once(primary).chain(subkeys) {
                    assert!(
                        fingerprint(&key.fingerprint),
                        "an invalid fingerprint was kept"
                    );
                    assert!(
                        key.grip.len() == 40 && fingerprint(&key.grip),
                        "a key without its keygrip was kept"
                    );
                }
            }
            assert_eq!(read(&listing(&keys)).ok(), Some(keys));
        }
        Err(error) => assert!(matches!(error, crate::Error::KeyManagement { .. })),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Key, listing, oracle, read};
    use crate::fuzzing::{bytes, config};

    fn key() -> impl Strategy<Value = Key> {
        (
            "[0-9A-F]{40}|[0-9A-F]{64}",
            "1|18|22",
            "[escaESCA]{0,4}",
            any::<bool>(),
            "[0-9A-F]{40}",
        )
            .prop_map(|(fingerprint, algorithm, capabilities, local, grip)| Key {
                fingerprint,
                algorithm,
                capabilities,
                local,
                grip,
            })
    }

    proptest! {
        #![proptest_config(config("gpg_listing"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn a_written_listing_reads_back(
            keys in proptest::collection::vec((key(), proptest::collection::vec(key(), 0..3)), 0..3),
        ) {
            let text = listing(&keys);
            prop_assert_eq!(read(&text).ok(), Some(keys));
            oracle(text.as_bytes());
        }

        #[test]
        fn a_subkey_before_any_primary_is_refused(subkey in key()) {
            let text = listing(&[(subkey, Vec::new())]).replacen("sec:", "ssb:", 1);
            prop_assert!(read(&text).is_err());
        }
    }
}
