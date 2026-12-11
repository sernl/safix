//! The `git_ident` row of `safix_core::fuzzing::INVENTORY`.

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| safix_core::fuzzing::git_ident::oracle(input));
