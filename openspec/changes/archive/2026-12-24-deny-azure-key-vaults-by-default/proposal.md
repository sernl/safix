# Proposal

## Why

A SOPS file's metadata can name an Azure Key Vault URL, and a sops that decrypts it presents the operator's Azure credentials to that URL, the same shape as GHSA-jgf3-f6rg-8x3h for Vault.
safix supports no Azure Key Vault recipients, so no sops child it starts needs to reach one.
sops releases after 3.13.3 read `SOPS_AZKV_ALLOWLIST` to refuse a Key Vault URL before any credential is used; 3.13.3, the release safix is tested against, does not read it.

## What Changes

- Every sops child safix starts carries `SOPS_AZKV_ALLOWLIST=none` unless the operator's environment sets it to a non-empty value, which reaches sops unchanged, exactly as `SOPS_HC_VAULT_ALLOWLIST` already does.
- The environment reference names the variable and states that sops 3.13.3 ignores it, so it protects nothing until a sops release that reads it is used.

## Capabilities

### Modified Capabilities

- `safix-cli`: the encrypting backend is denied every Azure Key Vault as well as every Vault server unless the operator names an allowlist.

## Impact

- `crates/safix-core/src/ciphertext.rs`.
- `crates/safix/tests/sops_environment.rs`.
- `docs/reference/environment.md`.
