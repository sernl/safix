# Tasks

## 1. Declarations

- [x] 1.1 Declare `flake.safix.agePlugins.<name>.{interactive,generate}` and `[age_plugins.<name>]`, read by both resolvers, published as `flake.safix.lib.agePlugins` with the card plugin beside it, and refuse `yubikey`, `pq`, `tag` and `tagpq` as names.
- [x] 1.2 Describe `[age_plugins]` in `schema/declaration-file.schema.json`, held to the parser by the age-plugin level of the schema agreement test.
  Verify `cargo test -j 3 -p safix --locked --test declaration_file`.
- [x] 1.3 Thread the declared plugins through `mkChecks` and `selectFor`, which take the registry with every record it carries.
  Verify that `nix build --dry-run` evaluates `checks.x86_64-linux.safix-installer-identity`, `safix-consumption-system` and `safix-examples-profiles`.
  Done: before this the flake failed to evaluate, with `mkChecks` and then `selectFor` called with the unexpected argument `agePlugins`.

## 2. Recipients and enrollment

- [x] 2.1 Refuse an undeclared plugin's recipient with `safix::recipient_kind_undeclared`, and an interactive plugin's recipient as a primary one with `safix::hardware_recipient`.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds tpm::a_non_interactive`.
  Done: passed.
- [x] 2.2 Enroll a declared plugin's key with `safix enroll <user> --plugin <name>`, from the generator, an identity file or a default identity, and prove it with the identity line alone.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds`, under age 1.4.0 and again with age 1.3.2 first on `PATH`, with age-plugin-tpm 1.0.1 on `PATH`.
  Done: 10 passed and none failed under each age.
  The TPM path runs age-plugin-tpm 1.0.1 against the software TPM it carries (`_AGE_TPM_SIMULATOR=1`): a key generated in one process opens in the next, so no swtpm was needed.
  The FIDO2 path runs the stand-in plugin under the name `age-plugin-fido2-hmac`, through real sops.
  Recorded, not observed: a hardware TPM, any FIDO2 key, age-plugin-fido2-hmac itself, age-plugin-se, and a Secure Enclave.
- [x] 2.3 Package `packages.safix.withAgePlugins` and give the integration suite age-plugin-tpm and the stand-in plugin.

## 3. Documentation and checks

- [x] 3.1 Document `flake.safix.agePlugins` in the declarations reference, `[age_plugins]` in the declaration-file reference, `enroll --plugin` in the CLI reference, each refusal in `refusals.md`, and each plugin in the hardware-keys guide with what was observed.
- [x] 3.2 Verify `openspec validate declare-age-plugin-recipients --strict`.
