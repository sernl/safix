# Tasks

## 1. The default

- [x] 1.1 Mint a hybrid identity from `keygen`, `keygen --kind age` and `init` unless `--classic` is given, and accept `--hybrid` as the default's name.
  Verify `cargo test -j 2 -p safix --locked --test keygen --test onboarding`.
  Done: 5 and 1 passed; the onboarding run mints `AGE-SECRET-KEY-PQ-1…` and imports and runs over it.
- [x] 1.2 Mint the kind `safix.identity.generateKeyKind` names at home-manager activation, hybrid by default.
  Verify `nix build .#checks.x86_64-linux.safix-installer-generate-key-kind .#checks.x86_64-linux.safix-installer-overrides`.
  Done: both built. The structural check reads the evaluated install script and finds `-pq=true` and a required `hybrid` recipient at the option's default, `-pq=false` and `classic` at "classic"; the overrides check runs the activation of a second profile left at the default and finds an `AGE-SECRET-KEY-PQ-1` identity minted, beside the classic profile's existing assertions.

## 2. Evidence over every path

- [x] 2.1 Let the harness mint hybrid fixture identities under the test-only `SAFIX_TEST_IDENTITY_KIND=hybrid`, read by `crates/safix/tests/harness` alone, and add `safix-integration-hybrid` and `safix-integration-hybrid-age-1-4-0`, which rerun the built suite with it.
- [x] 2.2 Run the whole suite in hybrid mode against age 1.3.2 and age 1.4.0.
  Recorded, not observed: the whole-suite run is made once on the merged tree.
- [x] 2.3 Run one test file per path the default touches with `SAFIX_TEST_IDENTITY_KIND=hybrid`.
  Verify `SAFIX_TEST_IDENTITY_KIND=hybrid cargo test -j 3 -p safix --locked --test write_path --test read_path --test data_key_replacement --test raw_age_roster --test install --test identity_custody --test migrate --test pass_path --test secretspec_provider`.
  Done: 8, 4, 5, 9, 23, 3, 25, 13 and 21 passed. Two had first failed in hybrid mode only, on fixtures and not on safix: `an_x25519_recipient_keeps_the_file_unverifiable` encrypted one raw age file to an SSH recipient beside the hybrid fixture recipient, which age refuses, and the mix case of `a_raw_age_destination_is_written_to_hybrid_recipients_and_refused_a_mix` used the fixture recipient as its classic one. Both now mint an explicit classic recipient and pass in hybrid and classic mode.

## 3. Documentation

- [x] 3.1 State the default, what stays classic, the native-age mixing rule and `AGE_PQC_REQUIRED` in the custody concept, the environment reference, the `keygen` reference and `safix keygen -h`.
- [x] 3.2 Verify `openspec validate mint-hybrid-identities-by-default --strict`.

## 4. The raw age cost

- [x] 4.1 Refuse a raw age audience mixing hybrid and classic recipients as `safix::raw_age_recipients_mixed` before `fix` writes anything and at every write, naming both remedies; `adduser` only declares, and the refusal comes at the `fix` it tells the operator to run.
  Verify `cargo test -j 3 -p safix --locked --test identity_offer -- fix_refuses_a_raw_age`.
  Done: `fix --yes` refused with the code and both remedies, and left the raw age file, `.sops.yaml` and `HEAD` as they were. The remedies are read from the plain reporter, since the graphical one wraps `safix keygen --kind age --classic` across two lines.
