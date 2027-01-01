---
title: "Syncing to Doppler and Infisical"
---

> **Experimental:** `doppler`, `infisical`.
> These targets may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a declared entry and a secret in Doppler or Infisical from drifting apart.
At the end a mapping names both sides, `safix audit` tells you whether they agree, and `safix sync` converges the one that has not moved.
The modes, the two-way memory and the report are the ones [Syncing to password managers](syncing-password-managers.md) describes; this page covers what differs for these two services.

safix never logs in, never holds a token and never prints one.
It runs the service's own client with the token you gave it, and refuses before reading any mapping when the client has none the service accepts.

## Doppler

A target is one config of one project, and a mapping names one secret in it.

```nix
{
  flake.safix.doppler = {
    project = "backend";
    config = "prd";
    prefix = "DB_";
    mappings.db = {
      mode = "safix-to-doppler";
      safix = {
        user = "alice";
        name = "db-password";
      };
      doppler.name = "DB_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#doppler"
[doppler]
project = "backend"
config = "prd"
prefix = "DB_"

[doppler.mappings.db]
mode = "safix-to-doppler"
safix = { user = "alice", name = "db-password" }
doppler = { name = "DB_PASSWORD" }
```

`project` is the project's identifier and `config` the config's name; both are required once a mapping is declared and are passed on every run, so neither a directory's `doppler setup` nor `DOPPLER_PROJECT` and `DOPPLER_CONFIG` decide where a value goes.
`prefix` is where `safix audit` looks for secrets no mapping declares: the empty string looks at every name, and null lists nothing.
One flake reaches one config; to keep two configs in step with safix, declare the second in a flake of its own.

```console
$ doppler login
$ safix audit doppler
$ safix sync doppler db
```

In CI, set `DOPPLER_TOKEN` instead of logging in.
A service token needs write access for the modes that write.
It belongs to one config, so safix asks which project and config the token answers about and refuses the run when they are not the declared ones.

Doppler's default naming admits capital letters, digits and underscores; the permissive naming a workplace can switch to admits more, and safix leaves that choice to the service.
The names Doppler reserves are refused at evaluation.

### How a value travels to Doppler

The value reaches `doppler secrets set <NAME>` on standard input, the form the client's own help recommends.
The client reads it line by line and joins the lines, so safix ends every line, the last included, and the joined text is the value with its own final newline kept.
Two things that reading would change are refused with `safix::secret_store_value_altered` before anything is sent: a carriage return at the end of a line, and a line longer than 65535 bytes.
A value that is not UTF-8 is refused with `safix::secret_store_value_not_text`.

### References in a Doppler value

Doppler replaces `${OTHER}` in a value when a program reads it.
safix reads and compares the stored text, so a pull copies `${OTHER}` as written, and a value from safix that holds `${...}` is stored as written and expanded by Doppler for its readers.
If a password of yours happens to contain `${`, turn secret referencing off for that project or choose another password.

A secret with restricted visibility is never returned to the client, so safix can neither compare it nor verify a write to it, and refuses the mapping.

## Infisical

A target is one folder of one environment of one project, on one instance, and a mapping names one shared secret in it.

```nix
{
  flake.safix.infisical = {
    address = "https://infisical.example.com";
    project = "3c90c3cc-0d44-4b50-8888-8dd25736052a";
    environment = "prod";
    path = "/backend";
    mappings.db = {
      mode = "two-way";
      safix = {
        user = "alice";
        name = "db-password";
      };
      infisical.name = "DB_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#infisical"
[infisical]
address = "https://infisical.example.com"
project = "3c90c3cc-0d44-4b50-8888-8dd25736052a"
environment = "prod"
path = "/backend"

[infisical.mappings.db]
mode = "two-way"
safix = { user = "alice", name = "db-password" }
infisical = { name = "DB_PASSWORD" }
```

`address` defaults to `https://app.infisical.com` and is always passed, so a repository's `.infisical.yaml` cannot send the token or a value to another instance.
`path` defaults to `/`, and the folder has to exist.
`prefix` works as it does for Doppler.

### The token Infisical needs

A run needs a machine identity's access token in `INFISICAL_TOKEN` or `INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN`, and is refused with `safix::secret_store_signed_out` before the client is started when neither is set.

```console
$ export INFISICAL_UNIVERSAL_AUTH_CLIENT_ID=<the identity's client id>
$ read -rs INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET && export INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET
$ export INFISICAL_DOMAIN=https://infisical.example.com
$ export INFISICAL_TOKEN="$(infisical login --method=universal-auth --silent --plain)"
$ safix audit infisical
$ safix sync infisical db
```

The client's own login session is not used, for two reasons.
Without a session the client starts a browser login by itself, and safix never logs in.
With one, it answers from a backup on disk when the instance cannot be reached, and a sync would compare against an old value.
A service token, whose text begins with `st.`, is refused as well: a read with one uses the project the token was made for, whatever project is declared.

### How a value travels to Infisical

`infisical secrets set NAME=<value>` puts the value in the argument vector, and `NAME=@<file>` stores the text `@<file>` when a token is used, so safix uses neither.
It uses `--file`, naming a link called `value.yaml` to `/dev/stdin` in a directory only you can enter.
The value travels the client's standard input as one escaped YAML string, no file holds it, and the link is removed when the run ends, an interrupted one included.
Several lines, quotes and any other text arrive as given.

The Infisical server trims a value and keeps at most one final newline.
A value with other white space at its start or end, or with nothing else in it, is refused with `safix::secret_store_value_altered` before anything is sent.

safix reads the shared secret as stored: references such as `${OTHER}` are not expanded, a personal override is ignored, and a secret that only an import provides counts as absent.
Infisical expands references for the programs that read the value, so the caution about `${` above applies here too.
When the identity may see a secret but not its value, the mapping is refused.

## Another writer between the read and the write

Neither client offers a condition on a write.
safix therefore reads the secret again immediately before writing and refuses with `safix::secret_store_moved` when it changed since the run first read it.
That narrows the window to the time between the second read and the write; it does not close it.
A change another writer makes inside that window is replaced by safix's value, and remains only in the service's version history.
If several writers change one secret, give only one of them the change.

After the write safix reads the secret back and refuses with `safix::secret_store_write_unverified` when it is not the value that was sent.

## Old versions stay readable

No mode deletes a secret or a version.
Both services keep the values a write replaces, and anyone allowed to read the history can still read them.
After you rotate a value, revoke the old one where it was used.
In Doppler, open the secret's version history and choose **Redact All Historical Values** to make old values unreadable for good.
In Infisical, the secret's version history shows them for as long as the project keeps versions.

## The companion of a two-way mapping

A two-way mapping keeps its last agreement in a companion secret beside the mapped one, named `<NAME>_SAFIX_SYNC_STATE`.
It holds a salted, slow hash of the value both sides last agreed on, and not the value.
Because both services hand every secret in a config or folder to a program, `doppler run` and `infisical run` put the companion in that program's environment as well; use a one-way mode where that is unwanted.
A name ending in that suffix is refused at evaluation.

## What was observed

Neither service was reached.
The two clients, doppler 3.77.1 and infisical 0.44.2, were run by hand with the commands safix runs against a local stand-in for each API, which showed how a value on standard input arrives, what an absent secret prints and what a missing token does.
Every check in this repository uses a stub of each client.
How the services store a value, their permissions, their version histories and the answers they give a service token are taken from their documentation and, for Infisical, its server's source, and are unobserved.

## Refusals

| Code | When |
| --- | --- |
| `safix::secret_store_signed_out` | The client has no token, a token the service refuses, or an Infisical service token |
| `safix::secret_store_moved` | The secret changed between this run's read and its write |
| `safix::secret_store_write_unverified` | The secret did not read back as the value that was sent |
| `safix::secret_store_value_altered` | The value holds what the client or the server would change |
| `safix::secret_store_value_not_text` | The value is not UTF-8 |
| `safix::secret_store_answer_unreadable` | The service returns no value for the secret, or a Doppler token answers about another project or config |
| `safix::secret_store_address_ambiguous` | The name holds `=` or `,`, which the client reads as the end of a name |

[Refusal codes](../reference/refusals.md#secret-servers-and-cloud-secret-stores) has the remedies.
