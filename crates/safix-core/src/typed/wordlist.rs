//! The BIP-39 English word list, vendored as data.
//!
//! Taken from `bitcoin/bips` at the commit named in
//! `data/bip39-english.source`, under the MIT licence BIP 39 declares, and held
//! by a test to the SHA-256 recorded there. `passphrase` and `mnemonic` both
//! draw from it, as secretspec's do, so a declaration of either means the same
//! words under both tools.

use std::sync::LazyLock;

/// The list as it was vendored: 2048 lines, each ending in a newline.
const TEXT: &str = include_str!("../../data/bip39-english.txt");

/// How many words the list holds, which BIP 39 fixes.
#[cfg(test)]
const LENGTH: usize = 2048;

/// The 2048 words, in the list's own order.
static WORDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| TEXT.lines().collect());

/// The 2048 words, in the list's own order.
pub(crate) fn words() -> &'static [&'static str] {
    &WORDS
}

/// The word at `index`, which is below 2048 by construction at every caller.
pub(crate) fn word(index: usize) -> Option<&'static str> {
    words().get(index).copied()
}

#[cfg(test)]
mod tests {
    use super::{LENGTH, TEXT, words};

    const SOURCE: &str = include_str!("../../data/bip39-english.source");

    #[test]
    fn the_list_matches_its_recorded_digest() {
        let recorded = SOURCE
            .lines()
            .find_map(|line| line.strip_prefix("sha256: "))
            .expect("the source record names a digest");
        assert_eq!(
            crate::digest::sha256_hex(TEXT.as_bytes()),
            recorded,
            "crates/safix-core/data/bip39-english.txt no longer matches the digest in bip39-english.source"
        );
    }

    #[test]
    fn it_has_2048_sorted_unique_words() {
        let list = words();
        assert_eq!(list.len(), LENGTH);
        assert!(list.windows(2).all(|pair| pair.first() < pair.last()));
        assert!(
            list.iter()
                .all(|word| word.bytes().all(|byte| byte.is_ascii_lowercase()))
        );
    }

    #[test]
    fn four_letter_prefixes_are_unique() {
        let mut prefixes: Vec<&str> = words()
            .iter()
            .map(|word| word.get(..4).unwrap_or(word))
            .collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(prefixes.len(), LENGTH);
    }

    #[test]
    fn the_licence_is_one_the_repository_allows() {
        assert!(SOURCE.lines().any(|line| line.starts_with("license: MIT")));
    }
}
