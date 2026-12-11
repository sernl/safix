//! The `provider_request` row of `safix_core::fuzzing::INVENTORY`.

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| safix_core::fuzzing::provider_request::oracle(input));
