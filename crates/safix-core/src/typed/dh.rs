//! `dhparams`, written by `openssl`.
//!
//! A named group is one of RFC 7919's, which `openssl genpkey` writes at once;
//! a generated group is a fresh safe prime from `openssl dhparam`, which takes
//! seconds to many minutes depending on the size and the machine. Either way
//! `openssl` writes the PEM to standard output, which is read into a buffer
//! zeroed on drop, and the prime it states is checked against the declaration
//! before anything is handed on, so a tool that wrote another size or another
//! structure is refused rather than committed.
//!
//! The parameters are public data. The type stores them encrypted like every
//! primary value, because the entry a generator is declared on is always
//! secret.

use zeroize::Zeroizing;

use super::Minted;
use super::options::DhGroup;
use super::tools::Tool;
use crate::der;
use crate::error::{Error, Result};

/// The PEM label PKCS#3 parameters carry.
const LABEL: &str = "DH PARAMETERS";

/// Mint parameters for `group`.
///
/// # Errors
///
/// [`Error::GeneratorToolFailed`] when `openssl` fails, and
/// [`Error::TypedGeneratorMismatch`] when what it wrote is not PKCS#3
/// parameters of the declared group.
pub(crate) fn dhparams(tool: &Tool, generator: &str, group: DhGroup) -> Result<Minted> {
    let pem = match group {
        DhGroup::Named(bits) => tool.run(
            generator,
            [
                "genpkey".to_owned(),
                "-genparam".to_owned(),
                "-algorithm".to_owned(),
                "DH".to_owned(),
                "-pkeyopt".to_owned(),
                format!("group:ffdhe{bits}"),
                "-outform".to_owned(),
                "PEM".to_owned(),
            ],
            None,
            None,
        )?,
        DhGroup::Generated(bits) => tool.run(
            generator,
            [
                "dhparam".to_owned(),
                "-outform".to_owned(),
                "PEM".to_owned(),
                bits.to_string(),
            ],
            None,
            None,
        )?,
    };
    check(&pem, group).ok_or_else(|| Error::TypedGeneratorMismatch {
        generator: generator.to_owned(),
        role: "primary".to_owned(),
    })?;
    Ok(Minted {
        primary: Zeroizing::new(pem.to_vec()),
        roles: Vec::new(),
    })
}

/// Whether `pem` holds PKCS#3 parameters of `group`: a prime of the declared
/// size, odd, with a generator `openssl` offers, and for a named group the
/// all-ones top and bottom 64 bits every RFC 7919 prime has.
fn check(pem: &[u8], group: DhGroup) -> Option<()> {
    let body = der::pem(pem, LABEL)?;
    let parameters = der::dh_parameters(&body)?;
    let (bits, named) = match group {
        DhGroup::Named(bits) => (bits, true),
        DhGroup::Generated(bits) => (bits, false),
    };
    let odd = parameters.p.last().is_some_and(|byte| byte & 1 == 1);
    let generator = if named {
        parameters.g == [2]
    } else {
        parameters.g == [2] || parameters.g == [5]
    };
    let rfc7919 = !named || {
        let ones = |bytes: Option<&[u8]>| bytes.is_some_and(|run| run.iter().all(|b| *b == 0xff));
        ones(parameters.p.get(..8))
            && ones(
                parameters
                    .p
                    .len()
                    .checked_sub(8)
                    .and_then(|from| parameters.p.get(from..)),
            )
    };
    (parameters.prime_bits() == usize::try_from(bits).ok()? && odd && generator && rfc7919)
        .then_some(())
}

#[cfg(test)]
mod tests {
    use super::check;
    use crate::typed::options::DhGroup;

    /// RFC 7919's ffdhe2048, as `openssl genpkey -genparam` writes it.
    const FFDHE2048: &str = "-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
";

    #[test]
    fn the_declared_size_is_what_is_accepted() {
        let pem = FFDHE2048.as_bytes();
        assert!(check(pem, DhGroup::Named(2048)).is_some());
        assert!(check(pem, DhGroup::Generated(2048)).is_some());
        assert!(check(pem, DhGroup::Named(4096)).is_none());
        assert!(check(pem, DhGroup::Generated(3072)).is_none());
    }

    #[test]
    fn another_structure_is_refused() {
        let relabelled = FFDHE2048.replace("DH PARAMETERS", "X9.42 DH PARAMETERS");
        assert!(check(relabelled.as_bytes(), DhGroup::Named(2048)).is_none());
        assert!(check(b"", DhGroup::Named(2048)).is_none());
    }
}
