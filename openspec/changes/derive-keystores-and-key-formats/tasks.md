# Tasks

## 1. Declaration

- [ ] 1.1 Read both types and their options in both resolvers, project their sources as dependencies, and refuse a widened audience, a source not held, one entry named twice and a cycle.
  Verify `nix build .#checks.$SYSTEM.safix-typed-generators .#checks.$SYSTEM.safix-declaration-file-agreement .#checks.$SYSTEM.safix-declaration-file-refusals` and `cargo test -p safix-core --lib declaration_file`.

## 2. Conversion

- [ ] 2.1 Run the resolved OpenSSL inside the envelope without nix, probed before the first generator, and carry `bwrap` in the package.
  Verify `cargo test -p safix-core --lib sandbox` and the `a_conversion_never_runs_outside_the_sandbox` and `no_value_is_in_an_argument_or_the_environment` tests of `key_conversions`.
- [ ] 2.2 Judge the sources, write the value, read it back and compare it.
  Verify `nix build .#checks.$SYSTEM.safix-key-conversions`, which reads the result with OpenSSL and `keytool`.
- [ ] 2.3 Hold the PEM armour reader to an oracle.
  Verify `cargo test -p safix-core --lib pem_armour` and `cargo test -p safix-core --lib replay`.

## 3. Documentation

- [ ] 3.1 State the types, options, refusals, tools and variables in the references, and add the guide section, its samples held by `safix-typed-generators`.
