---
title: "Syncing to Google, Azure and Scaleway secret stores"
---

> **Experimental:** `google-secret-manager`, `azure-key-vault`, `scaleway-secret-manager`.
> These targets may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a declared entry and a secret in Google Secret Manager, Azure Key Vault or Scaleway Secret Manager from drifting apart.
At the end a mapping names both sides, `safix audit` tells you whether they agree, and `safix sync` converges the one that has not moved.
The modes, the two-way memory and the report are the ones [Syncing to password managers](syncing-password-managers.md) describes; this page covers what differs for these stores.

None of the three services runs offline, so safix has never been run against any of them.
Every statement below about a command-line client was read in that client's source at the version named, and tested against a stand-in written from it.
Every statement about a service rests on the provider's documentation.
Try a mapping on a secret you can afford to lose before you rely on one.

This is separate from sops: safix forces sops' own Azure Key Vault key service off, and no safix file is ever encrypted with a cloud key.
A mapping here copies a value into another store, which then holds it under its own access rules.

## Before you start

safix never logs in, never holds a store's credential and never prints a token.
Authenticate the client the way you normally do before a run; safix checks that it is authenticated and refuses otherwise, naming what you run.

| Target | Client | safix checks with | When signed out, run |
| --- | --- | --- | --- |
| `google-secret-manager` | `gcloud` | `gcloud auth list` | `gcloud auth login` |
| `azure-key-vault` | `az` | `az account show` | `az login` |
| `scaleway-secret-manager` | `scw` | `scw secret secret list` for a name nothing uses | `scw login` |

`gcloud auth list` and `az account show` read the client's own files, so a session that expired there is refused at the first read instead, with the same remedy.
A Google access token passed through `auth/access_token_file` is not an account `gcloud auth list` names, and is refused as signed out; a workload identity or service account activated with `gcloud auth login --cred-file` or `gcloud auth activate-service-account` is.

## What all three have in common

- A value reaches the client on standard input.
  It is in no argument vector, no environment variable and no file.
- No mode deletes, disables, enables, purges, recovers or destroys anything.
- Every write is read back by its own version number, and a version that does not return the value safix sent is reported as `safix::secret_store_write_unverified`.
- A two-way mapping keeps its last agreement, a salted, slow hash of the value and not the value, in a companion secret named `<name>-safix-sync-state` beside the mapped one.
  A mapped name may not end that way.
- A target names the project, vault or region its secrets are in, and is refused at evaluation without it.
  The client's own configuration never decides which one a sync writes into.

### Another writer between the read and the write

None of the three services accepts a condition on a new version: there is no way to say "only if the version I read is still the latest".
So safix asks for the latest version again immediately before the write, and refuses with `safix::secret_store_moved` where it moved.
That narrows the window to the time between that question and the write; it does not close it.
A version another writer adds inside that window is superseded by safix's, and stays readable as an older version.
If several writers change one name, give only one of them the change.

Creating a secret is conditional on Google alone, where the service refuses a name that exists.
On Azure and Scaleway a create has the same window as a change.

### Old versions stay readable

All three keep the version a write supersedes, and safix trims none.
After you rotate a value, the old one stays readable to anyone allowed to read old versions, until you act.
The command for it is in each store's section.

## Google Secret Manager

```nix
{
  flake.safix.googleSecretManager = {
    project = "example-production";
    prefix = "app-";
    mappings.db = {
      mode = "safix-to-google-secret-manager";
      safix = {
        user = "alice";
        name = "db-password";
      };
      googleSecretManager.name = "app-db";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#google-secret-manager"
[google-secret-manager]
project = "example-production"
prefix = "app-"

[google-secret-manager.mappings.db]
mode = "safix-to-google-secret-manager"
safix = { user = "alice", name = "db-password" }
google-secret-manager = { name = "app-db" }
```

```console
$ gcloud auth login
$ safix audit google-secret-manager
$ safix sync google-secret-manager db
```

`project` is passed as `--project`, and `account`, where you set it, as `--account`.
`location` selects the project's regional secrets in one location; left null, the target is the project's global secrets.
`prefix` is where `safix audit` looks for secrets no mapping declares; null lists nothing.
A name is letters, digits, underscores and hyphens; anything else, a full resource name included, is refused at evaluation.

A value is stored byte for byte, whatever it holds, up to 65536 bytes; a longer one is refused with `safix::secret_store_value_too_large` before anything is created.
A new global secret takes the replication policy `gcloud` is configured with (`secrets/replication-policy` and `secrets/locations`), which is automatic unless you set it.
`gcloud` creates a secret and its first version in two requests; if a run stops between them, the next one adds the version.
A secret whose latest version is disabled or destroyed is refused rather than given a new version.

The account needs `secretmanager.versions.access`, `secretmanager.versions.get` and `secretmanager.secrets.get` to compare, `secretmanager.versions.add` and `secretmanager.secrets.create` to write, and `secretmanager.secrets.list` where a prefix is declared.

After a rotation, destroy the version nothing needs any more:

```console
$ gcloud secrets versions destroy 3 --secret=app-db --project=example-production
```

`gcloud` keeps a copy of what it prints in a log file under its configuration directory.
safix asks for every answer in a format marked `private`, which `gcloud` leaves out of that file, and turns its HTTP logging off.

## Azure Key Vault

```nix
{
  flake.safix.azureKeyVault = {
    vault = "example-production";
    prefix = "app-";
    mappings.db = {
      mode = "safix-to-azure-key-vault";
      safix = {
        user = "alice";
        name = "db-password";
      };
      azureKeyVault.name = "app-db";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#azure-key-vault"
[azure-key-vault]
vault = "example-production"
prefix = "app-"

[azure-key-vault.mappings.db]
mode = "safix-to-azure-key-vault"
safix = { user = "alice", name = "db-password" }
azure-key-vault = { name = "app-db" }
```

```console
$ az login
$ safix audit azure-key-vault
$ safix sync azure-key-vault db
```

`vault` is passed as `--vault-name`, and `subscription`, where you set it, as `--subscription`.
A name is letters, digits and hyphens; an underscore, a dot or a slash is refused at evaluation.
Key Vault ignores the case of a name, so two mappings whose names differ only in case are refused as one address.

The value reaches `az` as `--file /dev/stdin --encoding utf-8`, which `az` reads in Python's text mode.
Text mode turns a carriage return, alone or before a newline, into a newline, so a value holding one is refused with `safix::secret_store_value_altered` before anything is sent, and a value that is not UTF-8 with `safix::secret_store_value_not_text`.
`--encoding base64` would carry any bytes, but the vault would then hold base64 text, and every reader other than `az keyvault secret download` would receive that instead of the value; safix does not use it.
A trailing newline arrives as given.
The vault keeps at most 25 KB in one secret and refuses more itself.

Tags, a content type, an expiry and an activation date belong to one version in Key Vault, and `az` gives a new version none but its own `file-encoding` tag.
What you attached to an earlier version stays there, so set it again on the new one if something reads it.

A name held by a deleted secret that can still be recovered cannot be written.
safix relays the vault's refusal and neither recovers nor purges it; run `az keyvault secret recover` or `az keyvault secret purge` yourself, whichever you mean.

The identity needs the get and set permissions on secrets, and list where a prefix is declared.

After a rotation, disable the version nothing needs any more; Key Vault deletes a secret whole and not by version:

```console
$ az keyvault secret set-attributes --vault-name example-production --name app-db --version <version> --enabled false
```

With `logging.enable_log_file` set, `az` writes request and response bodies to a log file, the value among them.
safix turns that off for the processes it runs, and your own `az` commands still do it.

## Scaleway Secret Manager

```nix
{
  flake.safix.scalewaySecretManager = {
    project = "11111111-2222-3333-4444-555555555555";
    region = "fr-par";
    prefix = "/app/";
    mappings.db = {
      mode = "safix-to-scaleway-secret-manager";
      safix = {
        user = "alice";
        name = "db-password";
      };
      scalewaySecretManager = {
        path = "/app";
        name = "db";
      };
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#scaleway-secret-manager"
[scaleway-secret-manager]
project = "11111111-2222-3333-4444-555555555555"
region = "fr-par"
prefix = "/app/"

[scaleway-secret-manager.mappings.db]
mode = "safix-to-scaleway-secret-manager"
safix = { user = "alice", name = "db-password" }
scaleway-secret-manager = { path = "/app", name = "db" }
```

```console
$ scw login
$ safix audit scaleway-secret-manager
$ safix sync scaleway-secret-manager db
```

`project` and `region` are passed as `project-id` and `region`, and `profile`, where you set it, as `--profile`.
`path` is `/` unless you set it, and a report spells the two together, as `/app/db`.
Scaleway addresses a secret by an id, so safix looks the path and name up in the project and region, and refuses with `safix::secret_store_address_ambiguous` where more than one secret holds both.
It looks again after creating a secret, before a value is sent to it.

A value is stored byte for byte, whatever it holds: `scw` reads `data=@/dev/stdin` as bytes.
A value longer than 65536 bytes, the size Scaleway documents, is refused with `safix::secret_store_value_too_large` before a secret is created for it.
A secret whose versions expire once accessed is refused without being read, because comparing it would spend it.
A secret whose latest version is disabled or scheduled for deletion is refused rather than given a new version.

The API key needs to list secrets and read and create versions in the project, and to create secrets where a mapping names one that does not exist.

After a rotation, disable or delete the version nothing needs any more:

```console
$ scw secret version delete <secret-id> revision=3 region=fr-par
```

`scw` quotes a malformed secret key in its own refusal; safix leaves that part out.
A CLI configuration file that sets `output` to something other than JSON overrides the format safix asks for, and the run is refused with `safix::secret_store_answer_unreadable`.

## What was observed

| Client | Version read | Client observed | Service observed |
| --- | --- | --- | --- |
| `gcloud` | google-cloud-sdk 591.0.0 | no, a stand-in | no |
| `az` | azure-cli 2.91.0 | no, a stand-in | no |
| `scw` | scaleway-cli 2.62.0 | no, a stand-in | no |

The versions are the ones nixpkgs packages at this flake's pin.
What a stand-in cannot show is what the real client and service answer: the wording of a refusal safix recognises, the permissions, the size limits and how soon a new version is visible.
An answer safix does not recognise is refused, and nothing is written on its account.

## Refusals

| Code | When |
| --- | --- |
| `safix::secret_store_unavailable` | The client cannot be run |
| `safix::secret_store_signed_out` | The client holds no credential the store accepts |
| `safix::secret_store_command_failed` | The client refused over one address; its own words follow |
| `safix::secret_store_entry_absent` | A pulling mapping's store holds no value at its address |
| `safix::secret_store_moved` | The secret changed between this run's read and its write |
| `safix::secret_store_address_ambiguous` | Two Scaleway secrets hold the path and name, or the store answered about another secret |
| `safix::secret_store_value_not_text` | The value is not UTF-8, on Azure |
| `safix::secret_store_value_altered` | The value holds a carriage return, on Azure |
| `safix::secret_store_value_too_large` | The value is over 65536 bytes, on Google or Scaleway |
| `safix::secret_store_write_unverified` | The new version did not read back as the value that was sent |
| `safix::secret_store_answer_unreadable` | The store answered in a shape safix does not read, or reading would spend the secret |

[Refusal codes](../reference/refusals.md#secret-servers-and-cloud-secret-stores) has the remedies.
