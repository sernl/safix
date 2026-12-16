---
title: "Using safix in CI"
---

## What you will have

This page shows you how to use safix on a CI runner that has no nix.
At the end the runner holds an identity of its own, a GitHub Actions job reads one scope of entries, a second job reports drift with `safix check --json` without any identity at all, and you know what each step exposes on the runner.

It continues the `shop` project of [Handing secrets to a process](process-delivery.md), declared in `safix.toml`.

## What the runner needs

The runner needs the `safix` command, `git`, and `sops` and `age` on `PATH`.
[Installing without nix](../../README.md#installing-without-nix) describes how to install the command and which tool versions it is tested against.
`SAFIX_SOPS` and `SAFIX_AGE` name the `sops` and `age` to run instead of the ones `PATH` finds, and `safix check` reports a tool found on `PATH` as a note that does not fail the run.

A repository declared in `safix.toml` alone needs no nix on the runner.
A repository declared in a flake does: every verb evaluates the declarations, so such a runner needs nix whatever else it has.

## Give the runner its own recipient

A runner is a holder like a person, with an age identity whose private half lives in the CI service's secret store.
Mint one on your own machine, outside the repository:

```console
$ age-keygen -o ci-key.txt
Public key: age1...
```

age 1.4 and later mint a hybrid post-quantum identity (`age1pq1…`) unless given `-pq=false`, which every age from 1.3 accepts; add it for the classic X25519 recipient shown here, or see [hybrid post-quantum recipients](../concepts/custody.md#hybrid-post-quantum-recipients) for what a hybrid one costs every file it reads.

Declare it in `safix.toml` and grant it the entries it needs:

```toml
[users.ci]
recipient = "age1..."

[profiles.default]
DB_PASSWORD = { held_by = "alice", shared_with = ["ci"] }
STRIPE_KEY = { held_by = "alice", shared_with = ["ci"] }
DATABASE_URL = { composed = "postgres://shop:${DB_PASSWORD}@localhost/shop" }

[scopes.server]
secrets = ["DATABASE_URL", "STRIPE_KEY"]
```

Then write the policy, commit it, and store the two values again:

```console
$ safix fix
$ git add -A && git commit -m "safix: grant the CI runner the server scope"
$ safix set alice db_password
$ safix set alice stripe_key
```

A grant changes an entry's audience, and the audience decides the file, so the two entries now belong in `secrets/safix/shared/alice,ci/secrets.yaml`, which alice and the runner can each open, and nobody else.
`fix` does not carry values from one file to another, and `safix check` reports both entries as holding no value until they are set there.
The values already stored stay in `secrets/safix/users/alice/secrets.yaml`, which `check` no longer reports; remove that file once nothing declared lives in it, or remove the stale keys with `sops secrets/safix/users/alice/secrets.yaml`.
`safix list ci` shows the runner's rows.

Store the `AGE-SECRET-KEY-…` line of `ci-key.txt` as a repository secret, here `SAFIX_CI_AGE_KEY`, and delete `ci-key.txt`.
sops, which safix runs to decrypt, reads that line from `SOPS_AGE_KEY`; see [Environment](../reference/environment.md#sops_age_key).

## Load a scope into a job

```yaml title=".github/workflows/guide-ci.yml#deploy"
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # install safix, sops and age here
      - name: Load secrets
        env:
          SOPS_AGE_KEY: ${{ secrets.SAFIX_CI_AGE_KEY }}
        run: safix env --scope server --format gha ci
      - name: Deploy
        run: ./deploy.sh
```

This repository runs this job and the drift job below on a GitHub-hosted runner, in its `guide-ci` workflow, on every change to safix's source, to this guide or to that workflow.
There the identity is a throwaway one the job makes for a throwaway `shop` repository, passed as `SOPS_AGE_KEY` exactly as above, and the job also checks that both variables reach `./deploy.sh` as the values stored.

The holder is named, `ci`, because the declarations name two and the runner's login name is neither of them; without it the run refuses with `safix::no_default_user`.
`SOPS_AGE_KEY` is set on the loading step alone, so no later step receives the identity.

What the loading step writes to standard output, with each value replaced by `***`.
The runner consumes these commands and shows none of them in the step's log; observed on a GitHub-hosted runner, the log shows the access-log notice alone, and a later step that echoes a delivered variable shows `***`:

```text
::add-mask::***
::add-mask::***
::add-mask::***
```

One mask command is printed per line of each delivered value and of each value decrypted to build one, here `DATABASE_URL`, `STRIPE_KEY` and the `DB_PASSWORD` composed into the URL, all of them before anything is written to the file `GITHUB_ENV` names.
Each variable is then appended to that file as `NAME<<SAFIX_EOF_…`, a delimiter of 32 random hex digits that occurs in no value, so a value of several lines arrives whole, and `./deploy.sh` and every later step see `DATABASE_URL` and `STRIPE_KEY`.
With `GITHUB_ENV` unset or empty the step refuses with `safix::github_env_unset` before anything is decrypted, and a variable whose name begins `GITHUB_` is refused, because the runner will not set one.

A runner is not a coding-agent session unless the job sets one of the variables [agent detection](../reference/environment.md#coding-agent-detection) reads, so the step needs no `--reason`.
The access log is written under the runner's home directory, which a hosted runner discards with the job and a self-hosted one keeps.
The step's standard error carries one line saying where that log is.

## Report drift without an identity

`safix check` decrypts nothing, so a job that judges the repository needs no secret at all:

```yaml title=".github/workflows/guide-ci.yml#drift"
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # install safix, sops and age here
      - run: safix check --json > check.json
```

The step fails exactly when `safix check` without `--json` would: when at least one finding has `"fails": true`.
`check.json` is one `check/1` document holding every finding with its stable `safix::check::` code, whether it fails and the commands that resolve it, then each entry with its file, key, whether a value is present, its generator, its rotation deadline and its declared variable and scopes:

```console
$ safix check --json | jq -c '{ok, findings: [.findings[] | {code, fails, remedies}]}'
{"ok":false,"findings":[{"code":"safix::check::valueless_name","fails":true,"remedies":["safix set alice new_one","or every required entry without one: safix set --missing alice"]},...]}
```

`present` means the encrypted file holds the key; nothing was decrypted to say so.
The document carries user names, entry names, file paths, recipients and record timestamps, which anyone who can read the repository already has, and never a value or a digest of one.
Branch on `code` and `fails`; `remedies` is prose for a person and its wording can change between releases.

A scheduled job can report what is past its rotation deadline the same way, also without an identity:

```console
$ safix rotate --due --dry-run --json | jq -c '.due'
[{"user":"alice","name":"grafana-secret-key","policy":"quarterly","overdueSeconds":0,"producer":"grafana-secret-key"}]
```

It exits zero whatever is due, so read `due` and `typed` rather than the exit status; [Rotating secrets](rotating-secrets.md) describes both lists.
`safix schema check` and `safix schema rotate-due` print the published schemas, and [JSON output](../reference/json-output.md) describes the envelope.

## What the runner exposes

| Where | What | Who can read it |
| --- | --- | --- |
| `SOPS_AGE_KEY` on the loading step | The runner's private identity | That step's processes, and the runner's administrators |
| The `::add-mask::` lines | Each delivered value and each component of one, which the runner then hides in the job's log | The runner |
| The file `GITHUB_ENV` names | Each delivered value, as a variable of every later step | Every later step of the job, third-party actions included, and every process they start |
| The job's log | Whatever a step prints that is not exactly a masked line | Everyone who can read the job's logs |

Every value that went into the output is masked: `DATABASE_URL` as the whole URL, and the `DB_PASSWORD` composed into it on its own, though it is not delivered.
Masking is GitHub's best-effort filter over the job's log, not containment: a step that prints a value transformed, encoded or split across lines prints it in the clear, and every later step holds the values whatever the log shows.

Anyone who can change the workflow on a branch the secret is available to can read every value the runner's identity opens.
The identity opens every file whose audience includes `ci`, which is exactly what `shared_with = ["ci"]` granted.

## Taking the runner's access away

Remove `ci` from `shared_with` and run `safix fix`.
The two entries move back to `secrets/safix/users/alice/secrets.yaml`, which holds no value for them yet, and `safix check` says so.
Set a new value for each, issued anew where it came from, then remove the old file and commit:

```console
$ safix set alice db_password
$ safix set alice stripe_key
$ git rm -r 'secrets/safix/shared/alice,ci'
```

The values are new because the runner's identity still opens the old file in every earlier commit.
Delete the repository secret as well.
[After removing access](after-removing-access.md) walks the same sequence, and the [threat model](../concepts/threat-model.md) states the rule behind it.
