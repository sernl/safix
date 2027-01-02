---
title: "Bundles and hosts"
---

See [Linux servers](../../guides/servers-without-nix.md) and [Macs](../../guides/macs-without-nix.md) for setup and service ordering.
Only accept bundles from trusted administrators: a manifest controls where values are written and which programs run.
Hashes detect corruption; they do not authenticate the sender.
For a [signed project](../../guides/signing.md#sign-an-installation-plan), the target verifies the approved plan and each encrypted document against a local trust record.

## sign an installation

```text
safix sign --machine NAME [--full]
safix sign --user PERSON [--machine NAME] [--full]
```

An unrestricted signer reviews the installation at a terminal.
After the first approval only changes are shown, unless you request both plans with `--full`.
Approval commits the statement, review copy and any required history.
The plan identifies stored paths rather than current ciphertext digests.

## bundle

```text
safix bundle <name> --output DIR [--user [--machine NAME]]
safix bundle --all --output DIR
```

Resolve the named machine from the project's declarations, check the manifest and encrypted documents and prepare a directory without decrypting any values.
For a flake, the operator evaluates `safix.lib.installation` with Nix; the target needs neither Nix nor a checkout.
Only [machine declarations](../declarations.md#machine-installation) apply, not host-local profile settings.

### Options

`--output` names a new directory.
`--user` selects a person instead of a machine.
`--machine` applies machine and tag overrides to that person's entries.
`--all` requires a signed project and approved plans for all enrolled standalone machines, even those without a deployment address.
It creates `DIR/NAME` per machine without a fleet index, a decryption identity or a signing operation.
Pending machines and machines managed by system configurations are omitted.
Use a new output path for each publication.

### What it writes

`bundle.json`, `manifest.json` and the selected encrypted documents named by their SHA-256 digests.
The manifest, names and template text are public information.
Keep secret values out of identity command arguments.
`deploy` displays identity commands and their arguments, nondefault destinations and units to restart or reload before sending anything.
Signed bundles include the roster chain, plan, selected document statements and their history.
If a plan needs approval, `bundle` offers the same review and commit as `sign`, or refuses without a terminal.

### Exit status

The [common status](../cli.md#exit-status).

### Refusals

Invalid declarations, duplicate destinations, missing keys or documents and an existing output directory stop the build.
For a configured SSH conversion, install `ssh-to-age` or declare the SSH public line directly and run `safix fix`.

## deploy

```text
safix deploy (<name>... | --all | --tag TAG) [--to [USER@]HOST]
             [--jobs N] [--keep-going] [--dry-run] [--json]
             [--changed] [--rollback-on-failure]
safix deploy --status (<name>... | --all | --tag TAG) [--to [USER@]HOST] [--jobs N] [--json]
safix deploy <person> --user [--machine NAME] [--to [USER@]HOST] [--dry-run] [--json]
```

Prepare every bundle before the first SSH connection.
In a signed project, review the changed installation plans at one prompt.
Approve changed destinations with `safix sign --declarations` before deploying.
A refusal or a bad bundle stops the entire run before transfer.

### Options

List machines in the order you want to start them, or use `--all` to select them in name order.
`--all` skips pending machines, machines without an address and machines named in the project's NixOS, nix-darwin or System Manager configurations.
`--tag` TAG limits this selection to machines with that tag.
The report says why each machine was skipped.
No eligible machines is an error.

`--status` compares installations over SSH without uploading, signing or prompting for credentials.
It queries up to four machines at once by default; `--jobs N` sets the limit.
It returns zero only if every compared machine is current.
`deploy-status/1` lists each name and its `status`: `current`, `behind`, `ahead`, `unhealthy`, `unknown` or `unreachable`.
An authenticated descendant of the local version is ahead.
A fork or missing report is unknown; pending or failed service actions are unhealthy.
For a machine without an installation this boot, `reason` distinguishes `not installed since startup`, `last attempt failed` and `last attempt interrupted`.
`--changed` skips only current machines.
`--rollback-on-failure` requires an installed generation and restores it when a service action fails.
Restoring the previous selection does not reset the highest trusted version.
A configured timer will not reinstall that rejected bundle until a newer bundle succeeds or an operator explicitly retries with `host fetch`.
A failed first installation stops the rollout even after a successful rollback.
These three flags apply only to machine installations and cannot accompany `--dry-run`.

Set `deploy_to` in the machine declaration (`deployTo` in Nix).
For one named target, `--to` supplies or overrides the address.
Use a host or `user@host`, not an option string.
Configure the port, client identity and host alias in your SSH configuration.
Host key checking is strict.
For one target SSH runs in the foreground and can prompt for credentials.
For several, load the key into an SSH agent or open shared connections before starting.
Safix can use an existing SSH control socket but does not create one.
`--user` and `--machine` select entries as for `bundle`.
The remote command runs as the login user for a user deployment, as root for `root@HOST`, otherwise through `sudo -n`.

The first machine runs alone.
If it succeeds, up to four more run at once; use `--jobs` N to change this limit.
After a failure, running transfers finish but no new ones start.
With `--keep-going`, an unreachable first machine gives the next machine the first turn, and failures after the first success do not stop the rest.
A first installation that fails, a host key refusal or an uncertain first result still stops the run.
During a rollout, an interrupt stops new transfers and waits for those already running.
For a single target it also interrupts the foreground SSH client.

`--dry-run` shows destinations, proposed output paths and plans awaiting approval without contacting the machines or signing anything.
It cannot say which values are already installed.
`--json` prints a [deployment report](../json-output.md#deployments).

### What it writes

The receiving machine installs the bundle as for `host update`.
The same plan approval and commit rules apply as for `bundle`.

### Exit status

A failed transfer makes the command exit nonzero even with `--keep-going`.
See [exit status](../cli.md#exit-status) for interruptions.
For a new connection, SSH checks for a response every 15 seconds of silence and tolerates four unanswered checks.
An existing shared connection uses its own settings.
If a deployment is not acknowledged, run `safix host status` on that machine before retrying.
An unsuccessful run groups the machines by outcome after the totals.

### Refusals

The same as `bundle` and `host update`, plus SSH failures.

## host

```text
safix host setup <name> [--from DIR] [--user [--machine NAME]] [--generate-key] [--yes]
                 [--sealed-initrd-identity PATH | --initrd-identity PATH --accept-unencrypted-identity]
                 [--rotate DIR [--allow-disk-staging]] [--allow-disk-store]
                 [--trusted-roster DIGEST]
                 [--fetch URL [--every INTERVAL] [--max-age INTERVAL]
                  [--credential-file PATH]] [--notify JSON]
safix host seal-initrd PATH [--generate] [--replace]
safix host verify-initrd PATH [--from MANIFEST]
safix host fetch [--due]
safix host setup|remove --user-store NAME [--yes]
safix host trust --from DIR [--trusted-roster DIGEST] [--user]
safix host trust --forget [--user]
safix host update [name] --from DIR [--user [--machine NAME]]
safix host status [--user] [--json]
safix host rollback [--user]
safix host remove [--user] [--yes]
```

`setup` registers boot or login installation.
On a running Linux system, machine setup starts the installer so services that depend on it can restart during the first deployment.
On Linux, `seal-initrd` takes a single age identity on non-terminal standard input or creates one in memory with `--generate`.
It writes a TPM-only credential at the absolute path and prints only the public recipient to standard output.
It checks the credential type and reopens it before publication.
To change the recipient or replace a file the current TPM cannot open, pass `--replace`; safix keeps `PATH.previous` and refuses to overwrite a different backup.
`verify-initrd` opens the credential on this machine and prints the recipient; `--from` also checks that the identity can decrypt an initrd-only installer manifest.
Both commands require root, `age`, `systemd-creds` with TPM support and no unprotected disk swap.
For an existing setup, `trust --from` compares the repository, roster and fingerprints and offers to install the signed bundle.
Forgetting trust requires local confirmation and allows unsigned updates again.
`update` installs from a bundle directory or a trusted checkout with `safix.toml`.
For a checkout, safix reads declarations and ciphertext directly, without running git, filters or Nix.
A flake or a project selecting the Nix resolver needs a bundle from a trusted workstation instead.
The installing account must own the checkout, any nested vault and all files read, with no group or other write access and no links.
Ancestors may also belong to root.
For a machine, use `sudo install -d -m 700 /root/safix-source` and `sudo git clone --recurse-submodules <trusted-url> /root/safix-source`.
Alternatively, build a bundle as an ordinary user and review it before `sudo safix host update --from <bundle>`.
`setup --from` and `update --from` display the same actions as `deploy` before applying them.
`status` reports the selected and previous bundle without decrypting values.
`status --json` returns `host-status/1` with the machine, scope, interruption flag, `installation`, `lastAttempt` and `fetch`.
The installation records a fresh generation identifier, `installed_at` in Unix seconds, stored paths mapped to ciphertext SHA-256 digests in `entries`, and `actions` with the unit, operation and result.
Each `evidence` entry carries a `since` identifier for uninterrupted use of that ciphertext and the service actions required by the entry and its templates.
On a module-managed machine a reboot restarts this waiting period, because the runtime record cannot prove continuity across a reboot.
Service starts after publication can confirm a pending action; queuing a restart alone does not.
An unsigned version 1 bundle carries no stored paths, so its entries use ciphertext digests as keys.
`installation` is null without evidence of a completed publication in this boot session.
If the state directory fills or becomes read-only, boot still installs the selected bundle and warns when it cannot record evidence.
Restore write access and run `sudo safix host boot` before relying on the report.
`lastAttempt` is null before the first recorded attempt this boot; `pending` after the writer exits means the operation was interrupted.
On machines with [signed service updates](../profile-options.md#safixupdatesenable), `updates` lists early uses, changes that require a rebuild, withheld entries and changes of access.
`fetch.record` gives the last attempt, success, result, consecutive failures and next scheduled time.
`fetch.ageSeconds` is null until the first success.
`fetch.stale` and `fetch.clockError` report an exceeded age limit or a clock that has gone backwards.
`rollback` reinstalls the previous bundle, exchanging the two selections.
`remove` unregisters installation and removes the bundles and runtime files, but does not stop consumers or revoke their cached values.
After unregistration, removal cannot be undone.
If interrupted, run the same removal command again.

### Options

`--fetch` names the HTTPS parent of the machine directories, not a machine URL or a Git repository.
It requires system scope, `curl`, an unprivileged `nobody` account and `--from` with a signed bundle and independently established trust.
`--every` defaults to `1h`.
`--max-age` must be at least the interval and marks a machine stale when its last success is too old.
Use a whole number with `s`, `m`, `h` or `d`, from five minutes to 365 days.
`--credential-file` is an absolute path to a root-owned regular file accessible only to root, containing one bearer token of at most 4096 bytes including an optional final newline.
`--notify` takes a JSON array such as `'["/usr/local/bin/alert", "web"]'`.
Safix sends one `fetch-event/1` JSON report on standard input when a failure starts, when the machine becomes stale and when it recovers.
It releases the installation lock first, invokes the command without a shell, passes only `PATH`, `HOME`, `USER`, `LANG` and `XDG_RUNTIME_DIR` and stops its process group after 30 seconds.
`host fetch` checks now; `host fetch --due` honors the next scheduled time, including retry backoff and jitter.
The service manager checks the deadline every two minutes and skips a check that is not due without failing the unit.
The first retry waits at least five minutes.
A clock correction that puts the last attempt in the future resets the schedule and triggers a fresh check, without resetting trust.
Safix reads the header and manifest, then downloads only ciphertext not already installed.
The transfer budget is 512 MiB and 30 minutes, with an eight-second connection timeout and a stall limit of 20 seconds below 128 bytes per second.
Safix rejects redirects.

- `name` pins one machine, or one person with `--user`, before any bundle can arrive.
  Pin `--machine` at setup too when using machine-specific overrides for that person.
  To change either name, remove the installation and run setup again.
- `--from` on setup checks a source against the identity before registration; it is not a deployment.
- `--trusted-roster` supplies a digest obtained independently from `safix trust --show`.
  Set it or `SAFIX_TRUSTED_ROSTER` when establishing trust without a terminal; if both are set they must agree.
  The supplied roster must be current or an ancestor.
  `--yes` never approves a roster.
- `--generate-key` creates an age identity and displays the recipient.
- `--yes` confirms setup or removal after the preview.
- `--user` selects a user service on systemd or a login agent on macOS.
  `--machine` on a pull selects overrides as for `bundle`.
- `--rotate DIR` schedules daily `safix rotate --due --yes` in a user's clone.
  Setup checks generator tools, interactive prompts and staging before scheduling.
  With OpenRC, setup needs a running `crond` and permission to edit the user's crontab.
  The job runs daily at 03:17 local time.
  `host status --user` checks the registered line and `host remove --user` removes it without replacing unrelated jobs.
- `--allow-disk-staging` permits temporary plaintext on disk for the scheduled job, independently of the installed store.
  Setup and status report this choice.
- `--user-store NAME` on macOS administers only the named local user's tmpfs.
  `--allow-disk-store` on a Mac user's setup explicitly permits a disk-backed store instead.
- `--sealed-initrd-identity PATH` embeds the verified TPM credential, never an unsealed key.
  Setup previews the builder, TPM availability and protection; with `--from` it compares the recipient against the machine's declaration.
  `status --json` adds `boot` with `builder`, `protection` (`tpm2` or `unencrypted`), `identityReady`, `imagesCurrent` and `staleKernels`.
  `brokenCrypttabLines` lists the line numbers in `/etc/crypttab` that use the safix keyscript without a matching initrd entry.
  An empty list does not tell you which entries were intended for a disk.
  Images must carry the selected bundle and identity marker for every installed non-rescue kernel.
  This check does not authenticate the boot chain or replace a test boot.
- `--initrd-identity PATH` and `--accept-unencrypted-identity` authorize embedding a separate age identity in Linux boot images.
  Read the [boot requirements](../../guides/servers-without-nix.md#early-boot) first.

### What it writes

System state lives in `/var/lib/safix` on Linux and `/var/db/safix` on macOS.
User state lives in `~/.local/state/safix/host`.
Setup records the service definitions and their hashes; a generated `identity.txt` survives removal.
On initramfs-tools with an early identity it installs `/lib/cryptsetup/scripts/safix` but never edits `/etc/crypttab`.
Removal keeps this script while an active row uses it, so a reboot can still ask for the passphrase.
If setup stops after creating its record, run `safix host remove` and repeat setup.
If it stops before creating the record, repeat setup directly.
A deployment keeps the current and previous encrypted bundles and uses a third slot for staging.
For signed installations, `index.json` beside `setup.json` records the repository, latest roster, plan and document digests with the selected generation.
An update may deliver a descendant roster together with documents and a plan authorized by that roster.
Publication selects the generation and advances trust in the same rename.
Before that rename, recovery reinstalls the old selection; afterwards it uses the new one.
Rollback accepts only a retained local installation and never lowers the recorded versions.
The runtime service store is reached through `/run/safix` on Linux or `/var/run/safix` on macOS, or `safix` below the user's runtime directory.
A hook failure after publication does not undo publication.
Nothing is committed.

### Exit status

The [common status](../cli.md#exit-status).
An unconfigured status query succeeds.

### Refusals

`safix::document_operation` reports host failures including concurrent changes, edited service files, unsupported bundle versions and missing tools.
`safix::signing_refused` reports signature or trust failures; restore the accepted records and send a signed descendant.
An incomplete transfer does not select a new bundle.
After interruption, restart the service to reinstall the selected bundle.
Missing identities, invalid manifests and installation failures can also raise [installer refusals](../refusals.md).
