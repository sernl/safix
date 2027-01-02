# Design

## Context

`safix deploy` needs an operator who can reach every machine over SSH.
It cannot say which machines are behind, and a machine that was off misses the update.

## Decisions

### Machines report what they hold

`safix host status --json` gains the installed entries by stored path and ciphertext digest, the time of installation, the result of each restart or reload, and the last update attempt.
Write the same report for installations made by the NixOS, nix-darwin, home-manager and System Manager modules.
It contains no value and no digest of one.

`safix deploy --status (NAME... | --all | --tag TAG) [--json]` asks machines over SSH and shows each as current, behind, ahead, unreachable or unknown.
Expose this observation as one function in `safix-core`, because finishing a rotation relies on the same answer.
An answer safix cannot interpret is unknown, never current.

### Machines can fetch updates themselves

`safix host setup NAME --fetch URL [--every 1h]` adds a timer that fetches and installs.
Two sources serve the two project kinds:

- a Git repository with `safix.toml`, over SSH with a read-only key or over HTTPS;
- a published directory of bundles for a flake, written by `safix bundle --all --output DIR` and fetched over HTTPS.

Require a signed project and established trust before the first fetch.
Without signatures, whoever can change the repository could run programs as root on every machine, so refuse and explain.
Pass everything fetched through the existing verification of roster, plan, documents and order of versions.
Fetch into a private directory as an unprivileged account, without repository hooks, filters, submodule surprises or credentials in the URL.
Bound size, time and redirects.
The key that fetches must not be able to write, and the account that fetches must not be able to install.

Add a random delay, retry with backoff, and try again after the network returns.
Keep the installed generation when anything fails.
Signatures do not show that something newer is being withheld, so report the age of the last successful fetch and let `--max-age` turn it into a failed unit.
Reuse the `notify` command from finishing a rotation for failures.

### Deploying is predictable

`deploy --changed` skips machines that are current.
`deploy --rollback-on-failure` returns a machine to its previous generation when a unit declared to restart does not come back.
A later transfer never starts after an unhealthy first machine.

## Evidence required

- Model the order of fetch, verification, publication and trust with interruptions, an older repository and a fork.
- On real machines: a tampered repository, a rewound branch, an endless response, a full disk, a changed host key, a clock in the past, loss of power during publication, and two updates at once.
- Fetch on Debian, Fedora, Alpine and macOS, with fetch and deploy used together.
