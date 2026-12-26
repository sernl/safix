//! The terminal an embedding program may be holding, as this library sees it.
//!
//! The command holds the controlling terminal with echo off for the whole of a
//! run that may ask for a hidden value, so keys typed while the run works are
//! never shown. A child this library starts with the terminal as its standard
//! input reads it in whatever mode it finds it, so such a child must find the
//! terminal as the operator left it rather than as the run holds it. That is the
//! one thing this module is for: the program installs a [`Lender`], and the
//! library lends the terminal back for the lifetime of each such child.
//!
//! A child that sets the modes it needs itself — `sops` and the age plugins it
//! starts, a `pinentry`, `ykman` and `age-plugin-yubikey` on the pseudo-terminal
//! [`enroll::pty`](crate::enroll::pty) gives them — is not lent the terminal:
//! each of them turns echo on or off for its own read and puts back what it
//! found, and lending would show what the operator typed during the run's slow
//! work, which the hold exists to prevent.
//!
//! With no lender installed, which is every embedder that holds nothing, lending
//! does nothing.

use std::sync::OnceLock;

/// How an embedding program gives its terminal back for a child's lifetime and
/// takes it again afterwards.
///
/// Two plain functions, because the state they act on is the program's own
/// process-wide terminal record and not anything this library holds.
#[derive(Debug, Clone, Copy)]
pub struct Lender {
    /// Put the terminal in the state the operator had it in.
    pub lend: fn(),
    /// Put back the state the program holds it in.
    pub reclaim: fn(),
}

static LENDER: OnceLock<Lender> = OnceLock::new();

/// Install the program's lender, once per process.
///
/// False when one was already installed, which is then the one in force.
pub fn install(lender: Lender) -> bool {
    LENDER.set(lender).is_ok()
}

/// The terminal lent to a child for as long as this lives.
pub(crate) struct Lent(Option<Lender>);

/// Lend the terminal, if a lender is installed, until the guard is dropped.
pub(crate) fn lent() -> Lent {
    let lender = LENDER.get().copied();
    if let Some(lender) = lender {
        (lender.lend)();
    }
    Lent(lender)
}

impl Drop for Lent {
    fn drop(&mut self) {
        if let Some(lender) = self.0 {
            (lender.reclaim)();
        }
    }
}
