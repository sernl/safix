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

### Receiving values on a system managed by Nix

Use the signed channel for service credentials that must rotate independently of a system switch.
Use an ordinary rebuild over SSH for a change of policy, boot inputs or trust roots.
A rebuild alone is simpler, but gives the operator authority to replace the system and cannot update a disconnected machine from a per-machine feed.
Do not run a build or evaluate a downloaded flake as root.

#### Where a value can change

- NixOS installs the services manifest in `safix-install-secrets.service` or in the `safixInstallSecrets` activation script after users and groups.
  Both call the same installer script.
  Both can select values there if durable local state is already mounted and writable, including at first boot.
  With a separate late-mounted state partition use the unit after that mount, not early activation.
  A dry activation must not select or persist a new version.
- System Manager reuses the services script from its systemd reactivation unit after local filesystems and any user creation.
  The state directory must also survive switching profiles there.
- nix-darwin runs its installer during `openssh` activation before `etc` and `launchd`, then as a `RunAtLoad` daemon after the store mounts.
  Pass the new configuration directly to activation rather than looking through the previous generation's `/etc` link.
  A launchd consumer must still wait for its files at boot.
- The users and activation phases supply inputs to operations that have already run by the time the timer fires.
  The bootloader phase writes a boot artifact and the initrd has a separate identity and cannot rely on the real root, network or state directory.
  Do not claim that changing a file later updates any of these consumers.
  Verify the complete plan, including those inputs, and report changed ones as `pendingRebuild`.
  A document with any early use is never automatic evidence for retirement, even after rebuilding.
- Home Manager runs at home activation and through a user service or agent.
  It can report installation, but a system bundle is not a signed user plan and a user must not read the system fetch credential.
  The machine feed does not update homes.

#### Authority and selection

`safix.updates.enable` is off by default.
Enabling it requires an enrolled system machine, a signed project, validation and an approved machine plan.
An unsigned project keeps its existing rebuild path, not an unsigned network fallback.
SSH uses `host update`; setting `url` adds HTTPS with the same `every`, `maxAge`, `credentialFile` and `notify` settings as standalone setup.
Only the credential path enters the configuration.
The receiver and the standalone host installer cannot own the same store.

Today's module checks signed documents at build time, not an approved machine plan or its ancestry.
Produce a complete verified baseline bundle from the signed review copy, roster, statements and ancestors in the declaration and document roots, without a signing key.
Check the target, repository, configured signers and every stored source against the module's actual resolved manifest at build time.
Normalize only representation differences such as store prefixes, local identity discovery and the input hash.
Refuse module overrides or imported files not covered by the reviewed plan.
For every delivery verify the entire bundle and require the same reviewed policy bytes, including source bindings, selectors, conversions, templates, paths, ownership and unit actions.
Use the local manifest and substitute only verified ciphertext locations.
Never run an identity command or take an output path from the network.
On mismatch say that a rebuild with an approved plan is needed.

There is no single signed counter for a bundle.
Compare signed ancestry of the roster, plan and each document as `Trust::advance` does, retaining the high-water mark of absent paths too.
A larger serial on a sibling branch proves nothing.
Under one lock for activation, boot, SSH and fetch, compare the closure and the last accepted selection against durable trust.
Advance trust independently for the roster, plan and each document, never lowering a component.
At activation keep the closure policy and select the latest compatible signed statement per path.
Persist the chosen ciphertext, its proof and ancestry independently of the plan that supplied it.
An older policy names changed access; a newer policy with old documents reports “configuration built without the latest values; pull and rebuild”.
A fork of the roster cannot replace the recorded authorities.
Verify documents against those authorities, withhold only unsupported documents and their dependent templates and fail the unit with names after installing the rest.
Never treat that installation as evidence for retirement.
A newer approved closure may change policy only through activation.
Bind updates to the activated baseline so a timer from the outgoing generation cannot reinstall its policy after a switch.

#### Interruption, rollback and cleanup

Persist a private versioned selection and trust together, independent of the mutable incoming files and of the Nix store.
Keep the installed ciphertext and signed statements outside the store, including those selected from a closure.
Keep a document and its proof while an older system omits it, until a newer approved plan removes it.
Report only the subset installed for the running configuration.
Stage an inactive slot and switch the index atomically at publication; reuse only an inactive slot.
Do not clean the trust record on Nix garbage collection, rollback, disable or transient failure.
Keep service evidence in runtime storage and require fresh confirmation after boot.
Reinstall the recorded selection without writing the persistent index when nothing changed.
When a different generation boots with a complete prior selection but no space or read-only state, use the verified merge without writing a new index.
Read only the recorded slot and the closure, never a partially staged slot.
Warn, suppress evidence and block deliveries until a writable activation records the selection.
This exception is for activation only, never first enrolment or incoming updates.
Standalone boot attempts to invalidate its receipt before installation, but never withholds the selected bundle for lack of writable report storage.
Require both a matching boot session and a live runtime marker before reporting standalone evidence.
A failed protected deployment can restore the last good selection without lowering trust or letting the timer retry the rejected bundle.
A system rollback by itself never authorizes replay.

An attacker who can replace incoming files can deny service or supply a valid signed successor sooner than planned.
They cannot substitute credentials, restore an older signed value, change policy or authorize a signer.
Read bounded regular files once without following links, verify those bytes, then stage copies in private storage; never reopen the incoming paths to decrypt them.
Corrupt or missing selected files are a refusal, not permission to try an old closure.
Reject a memory-backed state directory and tell the administrator to persist the directory before activation.
Restore the complete private state from a current backup or explicitly re-enrol from a separately verified current closure, losing prior replay protection.
If an attacker can roll back the private trust directory too, local counters cannot detect that.
The same limit applies to lost state, restored disk snapshots, a pre-option system generation or a generation with the option disabled.
Retire those boot choices and protect the state volume before relying on rollback protection.
If this is not feasible, prefer a rebuild with controlled boot generations.

## Evidence required

- Model the order of fetch, verification, publication and trust with interruptions, an older bundle and a fork.
- On real machines: a tampered bundle, an older bundle, another machine’s bundle, an incomplete upload, a fork of signer history, an endless response, a full disk, a wrong certificate, a clock in the past, loss of power during publication, and two updates at once.
- Fetch on Debian, Fedora, Alpine and macOS, with fetch and deploy used together.
- Activate a newer policy signed against an older password, then reboot and verify both the rotated password and the independent service.
- Switch to a system that omits a rotated entry, advance another document and switch back offline.
- Boot from full and read-only state on Debian and on NixOS with and without the channel.
- On full and read-only state, switch to a different closure that needs both a previously rotated document and a new one, then record the selection when writes resume.
