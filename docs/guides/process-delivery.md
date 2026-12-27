---
title: "Handing secrets to a process"
---

## What you will have

This page shows you how to give a program the secrets it needs without writing them to a file it reads.
At the end, a development server starts with its database password in its environment, a GitHub Actions job reads the same entries, and you know what each way of delivering exposes and to whom.

## Declare the entries and a scope

Delivery reads the same declarations every other verb reads.
A scope names the entries one program needs, so that the program is not handed everything you hold.

```toml
[project]
name = "shop"
revision = "1.0"

[users.alice]
recipient = "age1..."

[profiles.default]
DB_PASSWORD = { description = "the application's database password", held_by = "alice" }
STRIPE_KEY = { description = "the payment provider's secret key", held_by = "alice" }
DATABASE_URL = { composed = "postgres://shop:${DB_PASSWORD}@localhost/shop" }

[scopes.server]
secrets = ["DATABASE_URL", "STRIPE_KEY"]
```

Write the recipient policy, commit it with the declarations, then store the two values:

```console
$ safix fix
$ git add safix.toml .sops.yaml && git commit -m "safix: declare the shop entries"
$ safix set db_password
$ safix set stripe_key
```

`fix` writes `.sops.yaml` and commits nothing; `set` prompts twice without echoing and commits the one file it wrote.
An entry declared as `DB_PASSWORD` in `safix.toml` is named `db_password` on the command line, and delivered as `DB_PASSWORD`.
`DATABASE_URL` holds no value of its own; it is built from `DB_PASSWORD` each time it is delivered.

## Start a program with its scope

```console
$ safix run --scope server -- npm run dev
```

The server starts with `DATABASE_URL` and `STRIPE_KEY` set.
`DB_PASSWORD` is decrypted to build the URL and is not set, and neither is any variable naming your age identity, so the server cannot open entries it was not given.
When the server exits, `safix run` exits with its status.
Where a reason is required, in a coding agent's session by default, add `--reason "<why>"`; the access is recorded with it before anything is decrypted.
In a coding agent's session the flag is the only way to give one, and `SAFIX_REASON` is not taken; see [The access log](../concepts/access-log.md#reasons).

An entry declared with `as_path = true`, and an `age` or `binary` entry, reaches the command as a path to a file of mode `0400` in a staging root of mode `0700`, removed when the command exits.
On Linux the root goes on `/dev/shm` or `$XDG_RUNTIME_DIR`, after safix has asked the kernel that the mount is tmpfs or ramfs.
macOS has no mount safix can establish is memory-backed, so there such a run refuses unless you pass `--allow-disk-staging`, and the file is then written to disk, under `$TMPDIR` unless `SAFIX_STAGING_DIR` or `XDG_RUNTIME_DIR` names a directory.
A tmpfs page can still be written to swap; a ramfs page cannot, except by hibernation, which writes both to the resume device.

To use a variable in the command line itself, let a shell inside the run expand it:

```console
$ safix run --only stripe_key -- sh -c 'curl -u "$STRIPE_KEY:" https://api.stripe.com/v1/balance'
```

Written as `safix run --only stripe_key -- curl -u "$STRIPE_KEY:" ...`, your own shell would expand `$STRIPE_KEY` before safix starts, to whatever it held then.

## Run with a value your team keeps elsewhere

`safix run` refuses when a required entry holds no value.
Where the value is in a store the entry is already mapped to, the entry can name that store, and a developer runs the application without first storing the value:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-fallback/safix.toml#entry"
[profiles.default]
STRIPE_KEY = { fallback = ["openbao", "1password"] }

[openbao.mappings.stripe]
mode = "openbao-to-safix"
safix = { user = "alice", name = "stripe_key" }
openbao = { name = "shop/stripe", key = "key" }

[onepassword.mappings.stripe]
mode = "1password-to-safix"
safix = { user = "alice", name = "stripe_key" }
onepassword = { vault = "Shop", item = "Stripe" }
```

Each word of `fallback` is a [sync target](syncing-password-managers.md), and the address read is the one that target's mapping declares, so nothing is written twice.
Under a flake the same declarations are:

```nix title="modules/flake/checks/declaration-file/fixtures/guide-fallback/module.nix#entry"
    users.alice.private.stripe_key.fallback = [
      "openbao"
      "1password"
    ];

    openbao.mappings.stripe = {
      mode = "openbao-to-safix";
      safix = {
        user = "alice";
        name = "stripe_key";
      };
      openbao = {
        name = "shop/stripe";
        key = "key";
      };
    };

    onepassword.mappings.stripe = {
      mode = "1password-to-safix";
      safix = {
        user = "alice";
        name = "stripe_key";
      };
      onepassword = {
        vault = "Shop";
        item = "Stripe";
      };
    };
```

```console
$ safix run --scope server -- ./server
safix: stripe_key holds no value in safix, and openbao holds no item at shop/stripe#key.
safix: stripe_key holds no value in safix; read from 1password at Shop/Stripe.
```

A value safix holds always wins, and then no store is started.
The next store is asked only when one says the item does not exist.
A store that is signed out, locked or unreachable, that refuses the read, or that holds the item without a value ends the run with its own refusal, because none of those says the item is not there.
When no store holds it, the run is refused as it is for any missing value, and the refusal names every store it asked.

The value is delivered and never stored: `safix sync openbao stripe` is what stores it, and `safix check` lists the entries still resting on a fallback.
The access log records which store answered.
An entry that also declares `prompt = true` is asked for only when no store holds it, as [both together](#a-store-first-then-you) shows.
`--no-fallback` reads no store for one run of `safix run`, `safix env` or `safix get`.

Where a mapping's target declares a server, as `[openbao] address = "https://bao.example.com"` does, the run asks it only when your own environment names the same one:

```console
$ export BAO_ADDR=https://bao.example.com
$ safix run --scope server -- ./server
```

Without that the run is refused before any store is contacted, because your token would go to an address the repository chose.
[Who is sent your session](../reference/declaration-file.md#who-is-sent-your-session) names the variable of each store.

Some stores cannot be named, because their answer for an item they withhold is their answer for one that does not exist; the [declaration reference](../reference/declaration-file.md#fallback) lists which.
No host installs a value this way, because an activation has no signed-in session, and neither `safix credential` nor the secretspec provider reads a store.

## Ask for a value when the command starts

An entry can have `safix run` ask for its value, either once, to store it, or each time, to store nothing.

```toml title="modules/flake/checks/declaration-file/fixtures/guide-asked/safix.toml#entries"
[profiles.default]
DEPLOY_TOKEN = { description = "the deploy token", prompt = true }
RELEASE_KEY = { prompt = { type = "multiline-hidden", description = "the PEM key the CA issued" }, as_path = true }
OTP = { description = "the six digits", stored = false }

[scopes.release]
secrets = ["DEPLOY_TOKEN", "RELEASE_KEY", "OTP"]
```

```console
$ safix run --scope release -- ./release.sh
```

The first run asks for `DEPLOY_TOKEN` and `RELEASE_KEY`, encrypts each to the people its declaration names, commits it and then asks for `OTP`.
Later runs find the first two stored and ask for `OTP` alone.

`prompt = true` asks as `safix set` does: hidden and twice.
The table form chooses how: `hidden`, `line`, `multiline` or `multiline-hidden`, with a `description` to show, and `safix generate` then asks for a missing value too.
Storing an answer to the table form stages it as a generator's output, so on macOS the run needs `--allow-disk-staging`, as `safix generate` does there; `prompt = true` stages nothing.
An answer left empty stores nothing, and the run is refused because the entry holds no value.

An entry declared `stored = false` has no file, no holder and no recipients.
Its value is asked for at each run that delivers it or an entry composed from it, goes into the command's environment, and is forgotten when safix exits.
Nothing about the value is written anywhere; the access log names the entry as one that was asked for.
Answered with nothing, a required entry is refused with `safix::answer_empty` and an optional one is left out.
`safix check` notes every such entry, `safix list` lists it apart from the stored ones, and `get`, `set`, `env` and the sync targets refuse it or pass over it, because there is no value to read.

### A store first, then you

`fallback` and `prompt = true` go together: the stores are asked first, and you only for what none of them holds.

```toml title="modules/flake/checks/declaration-file/fixtures/guide-store-then-ask/safix.toml#entry"
[profiles.default]
DEPLOY_TOKEN = { prompt = true, fallback = ["openbao"] }

[openbao.mappings.deploy]
mode = "openbao-to-safix"
safix = { user = "alice", name = "deploy_token" }
openbao = { name = "shop/deploy", key = "token" }
```

A run that takes values from both settles its [reason](../concepts/access-log.md) first, asks the stores, asks you for what is stored and commits it, asks for what is not stored, writes one access record naming both, and starts the command.
A store that cannot answer ends the run instead of turning into a question.
A run with no terminal still works where the stores hold everything it would have asked for.
`--no-fallback` asks no store, so you are asked at once.
An entry declared `stored = false` takes no `fallback`, and neither does one with a `prompt` table, which `safix generate` fills.

### Ask once for a missing value

To do the same once, for an entry that is meant to be stored but holds nothing yet, pass `--ask-missing`; `--set-missing` is the flag that asks and stores:

```console
$ safix run --ask-missing --scope server -- npm run dev
```

Under a flake, declare both on the delivery entry; a stored one is still placed under a user:

```nix
{
  flake.safix = {
    users.alice.private.deploy-token = { };
    delivery.entries = {
      deploy-token.prompt = true;
      otp = {
        description = "the six digits";
        stored = false;
      };
    };
  };
}
```

A stored entry that needs another kind of prompt declares it on its generator there, as in [Prompted secrets](generators.md#prompted-secrets).

The questions are put to your terminal rather than read from standard input, so you can still pipe into the command.
They are shown on standard error, so a run whose standard error you redirect asks without showing what for.
With no terminal, as in CI, the run is refused with `safix::prompt_needs_terminal` before anything is decrypted.
What you type before a question appears is discarded, and Ctrl-C leaves without starting the command and restores the terminal.
A value typed for one run is still a value the command holds: everything [below](#what-each-way-of-delivering-exposes) about `run` applies to it.

## Mask values in what the command prints

A command that logs its configuration, or a test that prints a failed request, can put a value it was given into its output, and from there into your terminal's scrollback or a CI log.
`--redact` replaces each delivered value in the command's standard output and standard error with `[REDACTED]`:

```console
$ safix run --redact --scope server -- sh -c 'echo "connecting to $DATABASE_URL"'
connecting to [REDACTED]
```

The values masked are the delivered ones, each value a delivered one is composed or extracted from, such as `DB_PASSWORD` above, and the contents of each file `as_path` delivers.
Each is also masked in its standard and URL-safe base64 spellings, padded or not, in its percent-encoded spelling with upper or lower hex, as a JSON string escapes it, and without one trailing newline.
A value split across two of the command's writes is still masked.
A certificate or key [converted](certificates-and-keys.md) on delivery is masked in both of its encodings, the bytes of each block and the PEM, and one delivered as `der` also in the wrapped lines `base64` prints.

To mask without the flag, declare it: `redact = true` on a scope masks every run of that scope, and `redact = true` on an entry masks that entry whenever it is decrypted for a run.
`redact = false` on an entry keeps it visible even when its scope or `--redact` asks for masking, and `--no-redact` turns masking off for one run.
Under a flake the same declarations live in `flake.safix.delivery`: `flake.safix.delivery.entries.db-password.redact = true;` on an entry, and `flake.safix.delivery.scopes.server = { secrets = [ "DATABASE_URL" "STRIPE_KEY" ]; redact = true; };` for a scope.

```toml
[scopes.server]
secrets = ["DATABASE_URL", "STRIPE_KEY"]
redact = true
```

Masking is not containment, and these are the limits:

- The command still holds every value; it can write one to a file, a socket, another process or its own children's argument vectors, and nothing there is masked.
- A value shorter than 6 bytes is not masked, because masking a short string replaces every unrelated occurrence of it and tells a reader where the value appears; nothing says a value was skipped, since saying so would tell a reader the value is short.
- Only the spellings above are masked: a value compressed, hashed, reversed, hex-encoded, split by terminal styling, or re-encoded in any other way passes through.
- The command sees pipes on standard output and standard error rather than your terminal, so a program that colours or pages its output only at a terminal behaves as it does in a pipe; standard input is still your terminal, and signals, the process group and the exit status are what they are without masking.
- Output that could be the start of a value is held back at most 100 ms. Then four or more bytes that begin a value are printed as `[REDACTED]`, and the rest of that value is masked when it arrives; up to three leading bytes of a value are printed as they are, so a value whose writer stalls after its third byte shows those three bytes, and the rest is masked.
- Ordinary output that happens to begin like a value and then stalls for 100 ms is printed as `[REDACTED]` too, and so is such a run at the end of the output.
- When the command exits, what it has written is printed and the pipes are closed, so a background process it left behind can no longer print through safix.
- Values whose spellings hold more than 1 MiB together are refused with `safix::redaction_too_large` before the command starts.

## Print entries for a tool that reads its own format

`safix env` prints the same selection in one format and starts nothing.

```console
$ eval "$(safix env --scope server --format shell)"
$ safix env --scope server --format dotenv > .env.local
$ safix env --scope server --format json | jq 'keys'
[
  "DATABASE_URL",
  "STRIPE_KEY"
]
```

`shell` prints `export NAME='value'` lines, `dotenv` prints `NAME='value'` lines, and `json` prints one object of variable to value on one line.
An entry delivered as a file is refused by `env`, because nothing would remove the file afterwards.

`env` refuses to print to a terminal unless you pass `--allow-terminal`, because the values would be on your screen and in your scrollback.
A file you redirect into is yours to remove.

## Hand entries to a GitHub Actions job

In a step, `--format gha` prints an `::add-mask::` command for every line of every value, including each value a delivered one is composed or extracted from, which the runner turns into masking in the job's log, and appends each variable to the file `GITHUB_ENV` names, which sets it for every later step:

```yaml
- name: Load secrets
  run: safix env --scope server --format gha
- name: Deploy
  run: ./deploy.sh
```

`./deploy.sh` sees `DATABASE_URL` and `STRIPE_KEY` in its environment.
With `GITHUB_ENV` unset, the run refuses with `safix::github_env_unset` before anything is decrypted.
The step needs an identity that opens the files, as every decrypting verb does; [Using safix in CI](ci.md) covers giving a runner one.

## Answer a tool's credential helper

Some tools start a helper program to ask for a credential rather than reading their environment.
`safix credential` is that helper for AWS, Cargo and Terraform, and finds each credential by the variable the tool itself would read, so the entries that serve `safix run -- <tool>` serve the helper too.
It decrypts only the entry the tool asked for, after recording the access with the verb `credential`, and stores nothing the tool hands it.

```toml
[profiles.default]
AWS_ACCESS_KEY_ID = {}
AWS_SECRET_ACCESS_KEY = {}
CARGO_REGISTRY_TOKEN = {}
terraform-cloud = { variable = "TF_TOKEN_app_terraform_io" }

[scopes.tools]
secrets = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "CARGO_REGISTRY_TOKEN", "terraform-cloud"]
```

For AWS, name the command in `~/.aws/config`; it prints the JSON `credential_process` reads, with `AWS_SESSION_TOKEN` when one is delivered:

```ini
[profile shop]
credential_process = safix credential aws --scope tools --repository /home/alice/src/shop
```

For Cargo, name safix as a credential provider in `~/.cargo/config.toml`; Cargo starts it as `safix --cargo-plugin` and passes the words after it in each request:

```toml
[registry]
global-credential-providers = ["safix --scope tools --repository /home/alice/src/shop"]
```

A `get` for crates.io answers `CARGO_REGISTRY_TOKEN`, and for a registry configured as `[registries.<name>]` answers `CARGO_REGISTRIES_<NAME>_TOKEN`; a registry with no such entry is answered not-found, so Cargo asks its next provider, and `cargo login` and `cargo logout` are answered as not supported.

For Terraform, put a link named `terraform-credentials-safix` to safix in the plugin directory and name the helper in `~/.terraformrc`:

```console
$ ln -s "$(command -v safix)" ~/.terraform.d/plugins/terraform-credentials-safix
```

```hcl
credentials_helper "safix" {
  args = ["--scope", "tools", "--repository", "/home/alice/src/shop"]
}
```

A `get` for `app.terraform.io` answers `TF_TOKEN_app_terraform_io`, each `.` of the host written `_` and each `-` written `__`; a host with no such entry is answered `{}`, and `terraform login` and `terraform logout` are refused with `safix::credential_write_refused`, since safix writes values with `safix set` alone.

`--repository` matters because each tool starts its helper in whatever directory it runs in.
Each helper refuses with `safix::credential_to_terminal` when its standard output is a terminal.
These protocols are implemented from the tools' documentation and source and tested by playing each tool's side; the tools themselves are not run in safix's tests.

## What each way of delivering exposes

| Channel | What is exposed | Who can read it | For how long |
| --- | --- | --- | --- |
| `run`, a variable | The value in the command's environment | The command and every process it starts; any process of the same user and root, through `/proc/<pid>/environ` | The command's lifetime, and each descendant's |
| `run`, a file | The value in a file of mode `0400` in a staging root of mode `0700`, on tmpfs or ramfs on Linux and on disk on macOS under `--allow-disk-staging` | The same user and root | The command's lifetime; after safix is killed with `SIGKILL`, until the next run on the same mount, logout or reboot; on a disk, also in free blocks afterwards |
| `env --format shell`, `dotenv`, `json` | Every selected value, on standard output | Whatever reads standard output: the next program in a pipe, a file you redirect into, your shell after `eval` | As long as that reader keeps it |
| `env --format gha` | Every selected value, in mask commands and in the `GITHUB_ENV` file | The runner, and every later step of the job, including third-party actions | The job's lifetime on the runner |
| `credential` | The credential the tool asked for, on standard output | The tool that started the helper | As long as the tool keeps it; Cargo keeps a token for its session |
| Nowhere | Argument vectors, safix's own standard error, refusals, the access log, the repository | Nobody | — |

A command handed a value can put it anywhere, including in its own children's argument vectors; that is the command's to get right.
Under `--redact`, safix masks the values in what the command prints on its standard output and standard error, and nowhere else.

## Where to go next

- [Command reference](../reference/cli/reading-values.md#run) for every flag of `run` and `env`.
- [Environment](../reference/environment.md#what-safix-run-hands-its-command) for what the command inherits.
- [Refusal codes](../reference/refusals.md) for the delivery refusals.
- [Threat model](../concepts/threat-model.md) for what every surface protects and exposes.
