# Route (1) probe

This is the transcript of the probe proposal.md summarizes, kept here because the run logs are not tracked.
It ran on 2026-12-11 with secretspec 0.21.1, sops 3.13.3 and age 1.3.2, each built from the pinned nixpkgs `0bb2eedc20e4739f29e8045034f2828ad7054f8f`, in a temporary directory with `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME` and `XDG_DATA_HOME` pointed inside it, a throwaway age identity in `SOPS_AGE_KEY_FILE`, and `SECRETSPEC_REASON` set because secretspec 0.21.1 requires a reason when it detects a coding agent.
Every value is a synthetic probe string.

## Setup

A `.sops.yaml` with two start-anchored, one-level rules in the shape `safix fix` writes, both to the throwaway recipient:

```yaml
creation_rules:
  - path_regex: ^secrets/safix/users/alice/[^/]+\.yaml$
    age: <recipient>
  - path_regex: ^secrets/safix/shared/alice,bob/[^/]+\.yaml$
    age: <recipient>
```

`secrets/safix/users/alice/secrets.yaml` held `db-password` and `API_TOKEN` at the root; `secrets/safix/shared/alice,bob/secrets.yaml` held `shared-token`; both were encrypted in place with `sops encrypt -i`.

```toml
[project]
name = "probe"
revision = "1.0"

[providers]
alice = "sops://secrets/safix/users/alice/secrets.yaml"
shared = "sops://secrets/safix/shared/alice,bob/secrets.yaml"

[profiles.default.defaults]
providers = ["alice"]

[profiles.default]
API_TOKEN = { description = "convention lookup falling back to the root key" }
DB_PASSWORD = { description = "safix entry with a hyphenated name", ref = { item = "db-password" } }
SHARED_TOKEN = { description = "audience directory with a comma", ref = { item = "shared-token" }, providers = ["shared"] }
MISSING = { description = "absent key", required = false }
```

## Reads

```text
--- decrypted layout (sops -d)
db-password: probe-db-value
API_TOKEN: probe-api-value
--- check
note: secretspec is now recording secret access to /tmp/tmp.gLLS0JU0Ex/home/.state/secretspec/audit.log (disable with [audit] enabled = false in ~/.config/secretspec/config.toml)
Checking secrets in probe (profile: default)...

✓ API_TOKEN - convention lookup falling back to the root key
✓ DB_PASSWORD - safix entry with a hyphenated name
○ MISSING - absent key (optional)
✓ SHARED_TOKEN - audience directory with a comma

Summary: 3 found, 0 missing, 1 optional
exit=0
--- get API_TOKEN
probe-api-valueexit=0
--- get DB_PASSWORD
probe-db-valueexit=0
--- get SHARED_TOKEN
probe-shared-valueexit=0
--- get MISSING
Error:   × Failed to get secret
  ╰─▶ Secret 'MISSING' not found

exit=1
--- run
API_TOKEN=probe-api-value DB_PASSWORD=probe-db-value SHARED_TOKEN=probe-shared-value
--- set NEW_ONE (write path)
Error:   × Failed to set secret
  ╰─▶ Secret 'Secret 'NEW_ONE' is not defined in profile 'default'. Available
      secrets: API_TOKEN, DB_PASSWORD, MISSING, SHARED_TOKEN' not found

exit=1
```

## A write, and a whole-document format

```text
--- set API_TOKEN through secretspec
Writing secret 'API_TOKEN' to sops://secrets/safix/users/alice/secrets.yaml?format=yaml (profile: default)
  target: /tmp/tmp.gLLS0JU0Ex/secrets/safix/users/alice/secrets.yaml ["probe"]["default"]["API_TOKEN"]
✓ Secret 'API_TOKEN' saved to sops (profile: default)
exit=0
--- decrypted layout after write (sops -d)
db-password: probe-db-value
API_TOKEN: probe-api-value
probe:
    default:
        API_TOKEN: probe-written-by-secretspec
--- get API_TOKEN after write
probe-written-by-secretspec
--- binary-format safix file
warning: primary provider sops://secrets/safix/users/alice/kubeconfig.binary failed: Provider operation failed: Unsupported SOPS format: binary. Supported formats: yaml, json, env, ini; will try fallback chain for affected secrets
Error:   × Failed to get secret
  ╰─▶ Provider operation failed: Unsupported SOPS format: binary. Supported
      formats: yaml, json, env, ini

exit=1
```
