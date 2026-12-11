//! Random bytes for the typed generators, and the one sampling rule over them.
//!
//! The bytes come from the operating system and from nowhere else:
//! `getrandom(2)` on linux, which blocks until the kernel's pool is initialised,
//! and `getentropy` on darwin. A failure is a refusal. There is no fallback and
//! no pseudo-random generator seeded from the source, because a value minted
//! from a weaker source reads exactly like one minted from the strong one, and
//! nothing afterwards could tell an operator which they hold.
//!
//! The generators draw through [`Source`] rather than calling [`fill`]
//! directly, so a test can hand them a fixed byte stream and hold their output
//! to a known answer.

use crate::error::{Error, Result};

/// Where a typed generator's random bytes come from.
pub(crate) trait Source {
    /// Fill every byte of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomnessUnavailable`] when the source cannot supply them.
    fn fill(&mut self, bytes: &mut [u8]) -> Result<()>;
}

/// The operating system's random source.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Os;

impl Source for Os {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<()> {
        fill(bytes)
    }
}

/// Fill every byte of `bytes` from the operating system's random source.
///
/// # Errors
///
/// [`Error::RandomnessUnavailable`] naming what the source reported.
pub(crate) fn fill(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|cause| Error::RandomnessUnavailable {
        cause: cause.to_string(),
    })
}

/// An index drawn uniformly from `0..n`, for `n` from 1 to 256.
///
/// One byte at a time, accepted only below the largest multiple of `n` that is
/// at most 256 and reduced modulo `n`; a byte at or above it is discarded and
/// another is drawn. Every index is therefore exactly as likely as every other,
/// where reducing every byte would favour the first `256 mod n` indices.
///
/// # Errors
///
/// What the source reports, and [`Error::RandomnessUnavailable`] for an `n`
/// outside the range, which no charset in this crate has.
pub(crate) fn uniform_index(n: usize, source: &mut dyn Source) -> Result<usize> {
    let size = u16::try_from(n)
        .ok()
        .filter(|size| (1..=256).contains(size))
        .ok_or_else(|| Error::RandomnessUnavailable {
            cause: format!("no uniform draw over {n} symbols"),
        })?;
    let limit = 256_u16.saturating_sub(256_u16.checked_rem(size).unwrap_or(0));
    loop {
        let mut byte = [0_u8; 1];
        source.fill(&mut byte)?;
        let [drawn] = byte;
        let drawn = u16::from(drawn);
        if drawn < limit {
            return Ok(usize::from(drawn.checked_rem(size).unwrap_or(0)));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Error, Result, Source, fill, uniform_index};

    /// A source that yields a fixed sequence of bytes and refuses past its end.
    pub(crate) struct Fixed(pub(crate) std::collections::VecDeque<u8>);

    impl Fixed {
        pub(crate) fn new(bytes: &[u8]) -> Self {
            Self(bytes.iter().copied().collect())
        }
    }

    impl Source for Fixed {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<()> {
            for byte in bytes {
                *byte = self
                    .0
                    .pop_front()
                    .ok_or_else(|| Error::RandomnessUnavailable {
                        cause: "the fixed stream ran out".into(),
                    })?;
            }
            Ok(())
        }
    }

    #[test]
    fn rejection_discards_the_biased_tail() {
        let mut source = Fixed::new(&[248, 5]);
        assert_eq!(uniform_index(62, &mut source).unwrap(), 5);
        assert!(source.0.is_empty());
    }

    #[test]
    fn the_last_unbiased_byte_is_kept() {
        let mut source = Fixed::new(&[247]);
        assert_eq!(uniform_index(62, &mut source).unwrap(), 247 % 62);
    }

    #[test]
    fn a_power_of_two_never_rejects() {
        for byte in 0..=255_u8 {
            let mut source = Fixed::new(&[byte]);
            assert_eq!(
                uniform_index(64, &mut source).unwrap(),
                usize::from(byte % 64)
            );
            let mut whole = Fixed::new(&[byte]);
            assert_eq!(uniform_index(256, &mut whole).unwrap(), usize::from(byte));
        }
    }

    #[test]
    fn every_index_is_reachable_and_none_beyond() {
        for n in [1_usize, 2, 10, 62, 94, 200, 256] {
            let mut seen = vec![false; n];
            for byte in 0..=255_u8 {
                let mut source = Fixed::new(&[byte, 0]);
                let index = uniform_index(n, &mut source).unwrap();
                assert!(index < n);
                if let Some(slot) = seen.get_mut(index) {
                    *slot = true;
                }
            }
            assert!(seen.iter().all(|reached| *reached), "n = {n}");
        }
    }

    #[test]
    fn each_index_has_the_same_number_of_accepted_bytes() {
        for n in [62_usize, 94] {
            let mut counts = vec![0_u32; n];
            for byte in 0..=255_u8 {
                let mut source = Fixed::new(&[byte]);
                if let Ok(index) = uniform_index(n, &mut source)
                    && let Some(count) = counts.get_mut(index)
                {
                    *count = count.saturating_add(1);
                }
            }
            assert!(
                counts.windows(2).all(|pair| pair.first() == pair.last()),
                "n = {n}"
            );
        }
    }

    #[test]
    fn a_size_outside_the_range_is_refused() {
        let mut source = Fixed::new(&[0]);
        assert!(uniform_index(0, &mut source).is_err());
        assert!(uniform_index(257, &mut source).is_err());
    }

    #[test]
    fn the_os_source_fills() {
        let mut bytes = [0_u8; 64];
        fill(&mut bytes).unwrap();
        assert!(bytes.iter().any(|byte| *byte != 0));
    }
}
