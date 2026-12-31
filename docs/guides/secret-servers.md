---
title: "Syncing to secret servers and cloud secret stores"
---

> **Experimental:** `hashicorp-vault`, `aws-secrets-manager`, `aws-parameter-store`.
> These targets may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a declared entry and a secret in OpenBao, HashiCorp Vault, AWS Secrets Manager or AWS Systems Manager Parameter Store from drifting apart.
At the end a mapping names both sides, `safix audit` tells you whether they agree, and `safix sync` converges the one that has not moved.
The modes, the two-way memory and the report are the ones [Syncing to password managers](syncing-password-managers.md) describes; this page covers what differs for these stores.

This is separate from sops.
safix forces sops' own HashiCorp Vault and Azure Key Vault key services off (`SOPS_HC_VAULT_ALLOWLIST` and `SOPS_AZKV_ALLOWLIST` are `none`), so no safix file is ever encrypted with a server's key.
A mapping here copies a value into another store, which then holds it under its own access rules.

## Before you start

safix never logs in and never holds a store's credential.
Authenticate the client the way you normally do before a run; safix checks that it is authenticated and refuses otherwise, naming what you run.

| Target | Client | safix checks with | When signed out, run |
| --- | --- | --- | --- |
| `openbao` | `bao` | `bao token lookup` | `bao login` |
| `hashicorp-vault` | `vault` | `vault token lookup` | `vault login` |
| `aws-secrets-manager` | `aws` | `aws sts get-caller-identity` | `aws login` |
| `aws-parameter-store` | `aws` | `aws sts get-caller-identity` | `aws login` |

## OpenBao and HashiCorp Vault

A secret in a KV version 2 engine is a map of keys at a path inside a mount.
A mapping names the path and the key; a sync changes that key and leaves the secret's other keys as they are.

```nix
{
  flake.safix.openbao = {
    address = "https://bao.example.com:8200";
    mount = "secret";
    prefix = "apps/";
    mappings.db = {
      mode = "safix-to-openbao";
      safix = {
        user = "alice";
        name = "db-password";
      };
      openbao = {
        name = "apps/db";
        key = "password";
      };
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#openbao"
[openbao]
address = "https://bao.example.com:8200"
mount = "secret"
prefix = "apps/"

[openbao.mappings.db]
mode = "safix-to-openbao"
safix = { user = "alice", name = "db-password" }
openbao = { name = "apps/db", key = "password" }
```

`flake.safix.hashicorpVault` takes the same options, with the store half under `hashicorpVault` and the modes spelled `safix-to-hashicorp-vault` and `hashicorp-vault-to-safix`.
`address` and `namespace` are passed to the client as `-address` and `-namespace`; left null, the client's own `BAO_ADDR` or `VAULT_ADDR` and configuration decide.
`prefix` is where `safix audit` looks for secrets no mapping declares; null lists nothing.

In a `safix.toml` the table and the store half are both named `hashicorp-vault`:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#hashicorp-vault"
[hashicorp-vault]
address = "https://vault.example.com:8200"

[hashicorp-vault.mappings.db]
mode = "safix-to-hashicorp-vault"
safix = { user = "alice", name = "db-password" }
hashicorp-vault = { name = "apps/db", key = "password" }
```

```console
$ bao login -address=https://bao.example.com:8200
$ safix audit openbao
$ safix sync openbao db
```

### How a value travels

The value reaches the client on standard input, through `kv put` or `kv patch` with `<key>=-`; the key's name is in the argument vector and the value is not.
Both projects document `<key>=-` as reading standard input.
The bytes are stored as given, a trailing newline and a carriage return included, and a value that is not UTF-8 is refused before anything is sent, because the engine stores a key's value as a JSON string.
After a write safix reads the version it made by its number, and refuses with `safix::secret_store_write_unverified` where that version does not hold the value sent.

### Another writer between the read and the write

Every write carries the version this run's own read observed, as `-cas`, so the server refuses a write onto a secret that changed in between: `-cas=0` creates only where no secret exists, and a change lands only on the version that was compared.
A refused write is reported as `safix::secret_store_moved` and the other writer's secret is kept; the next run compares against the new version.
A change is a `kv patch`, so it needs the `patch` capability on the secret's data path.

A mount answering the way a KV version 1 engine does is refused, because version 1 has no check-and-set.

### Old versions stay readable

KV version 2 keeps every version a write supersedes, up to the engine's `max_versions`.
No safix mode deletes, destroys or rolls back a version.
After you rotate a value, the old one stays readable to anyone whose policy can read old versions; destroy them yourself once nothing needs them:

```console
$ bao kv destroy -mount=secret -versions=1,2 apps/db
```

### What was observed

The OpenBao half was observed against `bao` 2.7.2 and `bao server -dev`, and `checks.safix-openbao-cli` repeats that against every build.
The HashiCorp Vault half is unobserved: `vault` is unfree and this flake admits no unfree package, so no check runs it.
It rests on the KV version 2 protocol the two servers share and on Vault's own documentation of `kv get`, `kv put`, `kv patch` and `kv list`, which documents the same `-cas`, `-mount` and `<key>=-` (developer.hashicorp.com/vault/docs/commands/kv, read on 2026-12-24).

## AWS Secrets Manager and Parameter Store

A secret or a parameter is one value under a name in one account and region.

```nix
{
  flake.safix.awsSecretsManager = {
    region = "eu-west-1";
    profile = "production";
    prefix = "app/";
    mappings.db = {
      mode = "safix-to-aws-secrets-manager";
      safix = {
        user = "alice";
        name = "db-password";
      };
      awsSecretsManager.name = "app/db";
    };
  };

  flake.safix.awsParameterStore = {
    region = "eu-west-1";
    prefix = "/app";
    mappings.token = {
      mode = "aws-parameter-store-to-safix";
      safix = {
        user = "alice";
        name = "api-token";
      };
      awsParameterStore.name = "/app/token";
    };
  };
}
```

In a `safix.toml` the same mappings are:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#aws"
[aws-secrets-manager]
region = "eu-west-1"
profile = "production"
prefix = "app/"

[aws-secrets-manager.mappings.db]
mode = "safix-to-aws-secrets-manager"
safix = { user = "alice", name = "db-password" }
aws-secrets-manager = { name = "app/db" }

[aws-parameter-store]
region = "eu-west-1"
prefix = "/app"

[aws-parameter-store.mappings.token]
mode = "aws-parameter-store-to-safix"
safix = { user = "alice", name = "api-token" }
aws-parameter-store = { name = "/app/token" }
```

`region`, `profile` and `endpoint` are passed as `--region`, `--profile` and `--endpoint-url`; left null, the CLI's own configuration and credential chain decide.
A Secrets Manager name ending in a hyphen and six characters is refused at evaluation, because the service reads it as the random suffix of an ARN, and an answer about any secret but the one named is refused at run time.

```console
$ aws login --profile production
$ safix audit aws-secrets-manager
$ safix sync aws-secrets-manager db
```

### How a value travels

The CLI reads any parameter from a file named with `file://`; safix names `file:///dev/stdin`, so the value travels the CLI's standard input and the argument vector carries only that literal.
The CLI reads that file in Python's text mode, which turns a carriage return, alone or before a newline, into a newline.
So a value holding a carriage return is refused with `safix::secret_store_value_altered` before anything is sent, and a value that is not UTF-8 with `safix::secret_store_value_not_text`; the CLI runs with `PYTHONUTF8=1` and `LC_ALL=C.UTF-8`, so it decodes and prints UTF-8 whatever the locale.
A trailing newline arrives as given.
A new parameter is created as a `SecureString`, and a change keeps the parameter's own type.
After a write safix reads the version it made by its own identifier, and refuses with `safix::secret_store_write_unverified` where that version does not hold the value sent.

### Another writer between the read and the write

A create is conditional on the service: `create-secret` fails when the name exists, and `put-parameter` without `--overwrite` fails when the parameter exists, so a name another writer took after this run's read is refused with `safix::secret_store_moved` and their value is kept.

A change is not conditional, because neither service offers check-and-set on a value.
Secrets Manager's `--client-request-token` makes a retried write idempotent and does not compare against the current version, and Parameter Store has no condition at all on `--overwrite`.
So safix rechecks the version this run read immediately before the write (`describe-secret` for the version labelled `AWSCURRENT`, `get-parameter` without decryption for the version number) and refuses with `safix::secret_store_moved` where it moved.
That narrows the window to the time between the recheck and the write; it does not close it.
A write another writer makes inside that window is superseded by safix's, and stays readable as an older version.
If several writers change one name, give only one of them the change.

The CLI repeats a request whose answer it did not get.
On Secrets Manager a repeat carries the same `ClientRequestToken`, so it adds no second version.
Parameter Store has no such token, so safix runs its writes there with `AWS_MAX_ATTEMPTS=1`: a write whose answer is lost is reported as failed, and the next run reads what the store holds.

### Old versions stay readable

Secrets Manager keeps the version a write supersedes labelled `AWSPREVIOUS` and Parameter Store keeps a parameter's history; no safix mode deletes a secret, a parameter or a version.
After you rotate a value, the old one stays readable to anyone allowed to read those versions, until it ages out of the store's own version limit.

### What was observed

Both services were observed through awscli2 2.36.31 against moto 5.2.3, a local emulator of the AWS APIs, and `checks.safix-aws-cli` repeats that against every build.
That shows how the CLI carries safix's vectors and how safix reads its answers, including the conversion of a carriage return.
AWS itself, its permissions, its encryption and its version limits, is unobserved.

## Where a two-way agreement is kept

A two-way mapping keeps its last agreement in a companion secret beside the mapped one, named `<name>.safix-sync-state`; on OpenBao and HashiCorp Vault it is under the same key as the mapping's.
A mapped name may not end that way.
The companion holds one line, a salted, slow hash of the value both sides last agreed on, and not the value.
Someone who can read it and not the mapped secret can test guesses against it, so give it the same access policy.
The store keeps the companion's superseded versions too, each a hash of an earlier value.

## Refusals

| Code | When |
| --- | --- |
| `safix::secret_store_unavailable` | The client cannot be run |
| `safix::secret_store_signed_out` | The client holds no credential the store accepts |
| `safix::secret_store_sealed` | The server is sealed |
| `safix::secret_store_moved` | The secret changed between this run's read and its write |
| `safix::secret_store_address_ambiguous` | An address splits into a path and a key more than one way |
| `safix::secret_store_value_not_text` | The value is not UTF-8 |
| `safix::secret_store_value_altered` | The value holds bytes the client's channel would change, such as a carriage return on the AWS CLI's `file://` |
| `safix::secret_store_answer_unreadable` | The store answered in a shape safix does not read, such as a KV version 1 mount |
| `safix::secret_store_write_unverified` | A write was answered as done and the version it made does not hold the value sent |

[Refusal codes](../reference/refusals.md#secret-servers-and-cloud-secret-stores) has the remedies.
