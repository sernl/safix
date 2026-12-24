# Tasks

## 1. The default

- [x] 1.1 Mint a hybrid identity from `keygen`, `keygen --kind age` and `init` unless `--classic` is given, and accept `--hybrid` as the default's name.
  Verify `cargo test -j 2 -p safix --locked --test keygen --test onboarding`.
  Done: 5 and 1 passed; the onboarding run mints `AGE-SECRET-KEY-PQ-1…` and imports and runs over it.
- [x] 1.2 Mint the kind `safix.identity.generateKeyKind` names at home-manager activation, hybrid by default.
  Recorded, not observed: the activation script was not evaluated or run; `safix-installer-overrides` now declares `generateKeyKind = "classic"` to keep holding the by-name request, and no check yet covers the hybrid default at activation.

## 2. Evidence over every path

- [x] 2.1 Let the harness mint hybrid fixture identities under the test-only `SAFIX_TEST_IDENTITY_KIND=hybrid`, read by `crates/safix/tests/harness` alone, and add `safix-integration-hybrid` and `safix-integration-hybrid-age-1-4-0`, which rerun the built suite with it.
- [x] 2.2 Run the whole suite in hybrid mode against age 1.3.2 and age 1.4.0.
  Recorded, not observed: started after this change was written; its result is reported with the change, not here.

## 3. Documentation

- [x] 3.1 State the default, what stays classic, the native-age mixing rule and `AGE_PQC_REQUIRED` in the custody concept, the environment reference, the `keygen` reference and `safix keygen -h`.
- [x] 3.2 Verify `openspec validate mint-hybrid-identities-by-default --strict`.

## 4. The raw age cost

- [x] 4.1 Refuse a raw age audience mixing hybrid and classic recipients as `safix::raw_age_recipients_mixed` before `fix` writes anything and at every write, naming both remedies; `adduser` only declares, and the refusal comes at the `fix` it tells the operator to run.
  Recorded, not observed: `fix_refuses_a_raw_age_audience_mixing_hybrid_and_classic_before_writing` in `identity_offer.rs` was written and clippy-clean but not yet run when this change was written.
