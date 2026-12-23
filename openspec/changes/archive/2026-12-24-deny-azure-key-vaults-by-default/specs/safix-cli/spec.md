## MODIFIED Requirements

### Requirement: The encrypting backend is denied every key-service address unless the operator says otherwise

Every invocation of the encrypting backend SHALL carry `SOPS_HC_VAULT_ALLOWLIST=none` and `SOPS_AZKV_ALLOWLIST=none`, each unless the operator sets it to a non-empty value, which SHALL reach the backend unchanged.
An invocation for a run that must not inherit ambient identity material SHALL also carry neither `VAULT_TOKEN` nor `VAULT_ADDR`.
The environment reference SHALL name these behaviours and GHSA-jgf3-f6rg-8x3h.

#### Scenario: An unset allowlist is set to none

- **WHEN** a value is written to a declared secret whose file does not exist yet, with `SOPS_HC_VAULT_ALLOWLIST` and `SOPS_AZKV_ALLOWLIST` unset
- **THEN** every backend invocation the run makes, the one creating the file and the one writing the value, carries `SOPS_HC_VAULT_ALLOWLIST=none` and `SOPS_AZKV_ALLOWLIST=none`

#### Scenario: An operator's allowlist wins

- **WHEN** the same write runs with `SOPS_HC_VAULT_ALLOWLIST` or `SOPS_AZKV_ALLOWLIST` set to a non-empty value by the operator
- **THEN** every backend invocation carries exactly that value for that variable
- **AND** none carries `none` for it

#### Scenario: An isolated run hands the backend no Vault credentials

- **WHEN** an installation decrypts with `VAULT_TOKEN` and `VAULT_ADDR` present in its own environment
- **THEN** the backend invocation carries neither variable
- **AND** it carries `SOPS_HC_VAULT_ALLOWLIST=none`

#### Scenario: The reference does not overstate the Key Vault allowlist

- **WHEN** the environment reference describes `SOPS_AZKV_ALLOWLIST`
- **THEN** it states that the sops release safix is tested against does not read the variable