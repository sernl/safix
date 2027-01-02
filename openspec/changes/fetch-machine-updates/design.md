# Design

## Context

`safix deploy` needs an operator who can reach every machine over SSH.
It cannot say which machines are behind, and a machine that was off misses the update.

## Decisions

### Machines report what they hold

`safix host status --json` gains the installed entries by stored path and ciphertext digest, the time of installation, the result of each restart or reload, and the last update attempt.
Write the same report for installations made by the NixOS, nix-darwin, home-manager and System Manager modules.
It contains no value and no digest of one.
Store standalone evidence beside the released index, bound to its digest, device, inode and change time.
A missing or mismatched receipt cannot prove continuity, including after a downgrade that replaced the index.
Module receipts expire at reboot and require new service start evidence.

`safix deploy --status (NAME... | --all | --tag TAG) [--json]` asks machines over SSH and shows each as current, behind, ahead, unhealthy, unreachable or unknown.
Expose this observation as one function in `safix-core`, because finishing a rotation relies on the same answer.
An answer safix cannot interpret is unknown, never current.

### Machines can fetch updates themselves

`safix host setup NAME --fetch URL [--every 1h]` adds a timer that fetches and installs.
Both project kinds publish separate machine directories with `safix bundle --all --output DIR`.
This reads approved plans without signing or decrypting and writes no fleet index.
A machine requests only its own directory over HTTPS, never a checkout or a list of other machines.
The header binds the manifest and the manifest binds every ciphertext by digest, so an incomplete upload cannot mix generations.

Require a signed project and established trust before the first fetch.
Without signatures, whoever can change the repository could run programs as root on every machine, so refuse and explain.
Pass everything fetched through the existing verification of roster, plan, documents and order of versions.
Download through an unprivileged account without installation authority.
Bound size and time, refuse redirects and credentials in the URL, and optionally read a bearer credential from a root-only file.

### Threat model

The server sees the machine name, request times, credential and that machine’s published files.
Without per-machine authorization, anyone who can reach the server can read names and ciphertext.
The network sees endpoints, timing and traffic sizes but HTTPS protects paths, credentials and content.
The network can prevent delivery and the server can withhold a new generation or return an old one.
The machine trusts neither party to choose its signers or installation plan.
No successful contact proves that the latest generation was served.

Check the deadline every two minutes and exit successfully when no fetch is due.
Add jitter and retry with backoff, waiting at least five minutes between attempts.
Keep the installed generation when a transfer or verification fails.
Signatures do not show that something newer is being withheld, so report the age of the last successful fetch and let `--max-age` flag stale installations.
A failed fetch fails the unit, but checks between attempts do not.
Report a backwards clock once and fetch immediately, without discarding trust.
Send `notify` only on transitions into failure, staleness and recovery, after releasing the installation lock.

### Deploying is predictable

`deploy --changed` skips machines that are current.
`deploy --rollback-on-failure` returns a machine to its previous generation when a unit declared to restart does not come back.
On a host with a timer, remember the rejected bundle so a scheduled fetch cannot silently undo the rollback.
A later transfer never starts after an unhealthy first machine.

## Evidence required

- Model the order of fetch, verification, publication and trust with interruptions, an older bundle and a fork.
- On real machines: a tampered bundle, an older bundle, another machine’s bundle, an incomplete upload, a fork of signer history, an endless response, a full disk, a wrong certificate, a clock in the past, loss of power during publication, and two updates at once.
- Fetch on Debian, Fedora, Alpine and macOS, with fetch and deploy used together.
