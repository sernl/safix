---
title: "Commands: people and identities"
---

This page describes `keygen`, `identity`, `adduser`, `enroll`, `group` and `upload`, the subcommands that create identities and change who is declared.
What every subcommand shares is in [Command reference](../cli.md), and the model behind them in [Custody](../../concepts/custody.md).

`adduser`, `enroll`, `group` and `upload` edit or read nix declarations, and under a declaration file they refuse with `safix::needs_nix`; `adduser` and `group` print the `safix.toml` text that declares the same thing.

## Delegation

`flake.safix.organizations.<o>.managers` names the people who scaffold for an organization, and a person's own `flake.safix.users.<u>.managedBy` consents to that.
Where both are declared, `enroll`, `group` and `rotation` accept those managers and refuse anybody else, judged against the identity the resulting commit will carry; there is no flag naming somebody else, so a scaffold and its attribution cannot disagree.

These refusals bind the cooperative path and are not authorization.
Anyone who can commit can edit the declarations by hand, evaluation refuses structure rather than people, and no delegation record places a key in any audience.
A person no organization manages is scaffolded by whoever can commit.

## keygen

```text
safix keygen [--for-someone-else] [<user>]
safix keygen --show
safix keygen --kind age [--hybrid]
safix keygen --kind pgp --uid <identity> [--expires 2y]
```

Mints an age identity with `age-keygen` and appends it to the managed identity file, `SAFIX_AGE_KEY_FILE` or `$XDG_CONFIG_HOME/sops/age/keys.txt`, then prints the public recipient and what to do with it.
The private half is never printed.
It appends and never truncates: sops tries every identity in the file, so a second identity beside a first works, and overwriting would lose the key to everything the first opens.
The identity is in that file unencrypted, protected by its mode `0600`.

Run it on your own machine, as yourself.
Minting another person's identity means holding their private key, so it takes `--for-someone-else`.
An existing SSH key works instead: `ssh-to-age < ~/.ssh/id_ed25519.pub` prints its age recipient, and `safix.identity.sshKeyPaths` names the private half.

The `--kind` forms need no repository.
`--kind age --hybrid` mints a hybrid X25519 and ML-KEM-768 identity with `age-keygen -pq=true`, whose recipient is `age1pq1` followed by 1952 characters.
Each hybrid recipient adds about 4.8 KB of metadata to every sops file wrapped to it, against about 0.57 KB for an X25519 one (measured with sops 3.13.3: one key's `sops.age` list is 4,814 bytes for a hybrid recipient and 570 bytes for an X25519 one), and every reader of such a file needs sops 3.12.0 or later, or age 1.3.0 or later.
`keygen` runs the `age-keygen` that `SAFIX_AGE_KEYGEN` names, or the first on `PATH`, and asks it for the kind by name: `-pq=false` for a classic X25519 identity, the kind every age mint is without `--hybrid`, and `-pq=true` with it.
Asking by name matters because the unflagged default differs between versions: age 1.3 mints a classic identity and age 1.4 a hybrid one.
The recipient minted is read back before anything is appended, and an identity of the other kind is refused with `safix::keygen_kind_mismatch`, naming both kinds, so an `age-keygen` older than 1.3.0, which has no `-pq` and mints classic identities alone, cannot satisfy `--hybrid`.
The Nix-wrapped `safix` sets `SAFIX_AGE_KEYGEN` to the `age-keygen` of the age it was built with.

`--kind pgp` makes an expiring Ed25519 certification primary key and a Curve25519 encryption subkey in the protected keyring, `SAFIX_GNUPGHOME` or `$XDG_DATA_HOME/safix/gnupg`, and pinentry asks for the passphrase.
Existing compatible keys are not weakened or replaced.
Key files are mode `0600` and private directories `0700`; symlinked paths, paths inside the repository and Nix-store paths are refused.
Back the key up with `safix identity backup` before relying on it.

`--show` prints the recipient of the identity already minted here and mints nothing.

On macOS, when the file written is not the one standalone sops reads by default and `SOPS_AGE_KEY_FILE` does not already name it, `keygen` also prints an `export SOPS_AGE_KEY_FILE='<file>'` line for standalone sops and clan.

### Options

```text
--for-someone-else   mint an identity for a person who is not you
--show               print the recipient of the identity already minted here
--kind age|pgp       which key profile to mint, with no repository
--hybrid             after --kind age, mint a hybrid post-quantum identity
--uid <identity>     the GnuPG user id; required by --kind pgp
--expires <2y>       the GnuPG primary key's expiry
```

### What it writes

The identity appended to the managed age file, or the keys written into the managed GnuPG keyring; nothing in the repository, and no commit.
`--show` writes nothing.

### Exit status

0 once the identity is written, or shown.

### Refusals

| Code | When |
| --- | --- |
| `safix::keygen_for_someone_else` | The person named is not you and `--for-someone-else` was not given |
| `safix::keygen_no_identity_yet` | `--show` found no identity minted here |
| `safix::keygen_failed`, `safix::keygen_no_public_key` | `age-keygen` failed or printed no recipient; nothing was appended |
| `safix::keygen_kind_mismatch` | `age-keygen` minted a classic identity where a hybrid one was asked for, or the reverse; nothing was appended |
| `safix::key_management` | A precondition of key custody failed, such as an unsafe path or mode |
| `safix::usage` | `--hybrid` anywhere but after `--kind age` |

## identity

```text
safix identity backup <age|pgp> <destination> --recipient <public-key>...
                      [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>]
                      [--reason <text>]
safix identity restore <backup> [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>]
```

`backup` encrypts the local managed age identity file, or the managed GnuPG keyring's secret keys, into a SOPS binary package at `<destination>`, wrapped to the recovery recipients named, then verifies it by decrypting with the recovery identity given.
Public GnuPG recipients are written `pgp:FULL_UPPERCASE_FINGERPRINT`.
A self-only backup is refused: a key cannot be its own recovery path.
No private key is printed or passed as a command argument, and a destination that exists is refused.
Backup refuses shared recovery keygrips, private files it cannot account for, hardware stubs and incomplete primary-key exports.

`restore` validates every private primary key and subkey before importing.
An existing age file, and a colliding GnuPG fingerprint or private keygrip, are refused, including private files absent from the public keyring.

A backup reads the private identity, so it is recorded in the access log with `--reason`.
Protect the recovery identity separately; safix does not escrow it.
See [Backing up an identity](../../guides/identity-backup.md).

### Options

```text
--recipient <public-key>   a recovery recipient; repeatable; required by backup
--age-key-file <path>      the recovery age identity that verifies or restores
--gnupg-home <path>        the recovery keyring that verifies or restores
--reason <text>            why the identity is read, for the access log
```

### What it writes

`backup` writes the package at `<destination>` and one access-log record.
`restore` writes the managed age identity file, or imports into the managed GnuPG keyring.
Neither commits.

### Exit status

0 once the package is verified, or the identity restored.

### Refusals

`safix::key_management` names the precondition that failed, for each refusal above.
The access-log refusals of the revealing verbs apply to `backup`; see [Revealing a value](reading-values.md#revealing-a-value).

## adduser

```text
safix adduser <name> <recipient> [--host <hostname>]... [--yes]
```

Declares a person who holds nothing yet: writes `safix/users/<name>.nix`, regenerates `.sops.yaml` from the policy that declaration implies, commits the two, and then runs [`flake.safix.onboardingHook`](../declarations.md#flakesafixonboardinghook) with the name, the recipient and every `--host` as its arguments.
The plan is confirmed on standard input before anything is written.

`<recipient>` is theirs: an age recipient (X25519 or hybrid post-quantum), an SSH public key, or `pgp:FULL_UPPERCASE_FINGERPRINT`.
Only its shape is checked; whether anyone holds the private half cannot be known from here.
An SSH key with a comment is passed as one quoted argument.
A recipient that needs a physical touch is refused for this field, because activation decrypts with nobody present; it belongs in that person's [`recoveryRecipients`](../declarations.md#flakesafixusersnamerecoveryrecipients).

`adduser` mints nothing: key creation is `keygen`, run by the person on their own machine.
It gives the person nothing to hold either.
Their first secret is a name under `private` or `carries`, then `safix fix` to write the creation rule, then `safix set`.

### Options

```text
--host <hostname>   passed to the onboarding hook; repeatable
--yes               answer the confirmation in advance
```

### What it writes

`safix/users/<name>.nix` and `.sops.yaml`, in one commit.
The hook runs after the commit, and whatever it writes is its own to stage.

### Exit status

0 once the commit is made and the hook, if any, succeeded.

### Refusals

| Code | When |
| --- | --- |
| `safix::bad_user_name` | The name is outside `[a-z0-9][a-z0-9_-]*` |
| `safix::bad_recipient`, `safix::hardware_recipient` | The recipient is malformed, or needs a card |
| `safix::already_declared`, `safix::scaffold_exists` | The person is already declared, or the file exists and declares no person |
| `safix::host_without_hook`, `safix::host_needs_hostname` | `--host` was given with no hook configured, or with no hostname after it |
| `safix::scaffold_declined` | The confirmation was declined |
| `safix::unparsable`, `safix::policy_eval_after_scaffold` | The written file does not parse, or the policy could not be evaluated after it; nothing was committed |
| `safix::hook_failed` | The hook exited non-zero, after the commit |

## enroll

```text
safix enroll [<user>] [--serial <n>] [--slot <n>] [--no-store-pin]
             [--mirror-to-store] [--store-database <path>]
             [--pin-policy <p>] [--touch-policy <p>] [--allow-disk-staging]
             [--trust-declared-recipients]
```

Takes one hardware key from a blank card to a proven recovery identity for the person.
Before selecting a card it inspects every governed file and refuses recipients the declarations do not name; raw age files need `--trust-declared-recipients`, which authorizes the declared roster without verifying a previous one.

In order, it selects the card, provisions PIV access on a factory-fresh card with a generated PIN, a generated PUK and a random management key that is stored nowhere, generates an age identity in the first empty retired slot (this is where you touch the card), appends the identity's stub to the identity file `keygen` appends to, adds the card's recipient to the person's `recoveryRecipients`, regenerates `.sops.yaml`, re-wraps every governed file, and commits.
It then registers the recipient with clan when `flake.safix.bridge.clanFlake` is set, runs `flake.safix.enrollHook`, stores the PIN and PUK as the person's own safix secret unless `--no-store-pin`, and proves the result by opening one governed file in the person's audience with the card's stub as the only identity reachable.
A card already provisioned is not re-provisioned, and its PIN is asked for once without echo.

Everything is additive: a recipient is appended, an identity block is appended, a name is declared.
A re-wrap that dropped a recipient a file had before the run is refused rather than committed.
A second card for the same person is this verb run again.

The stored PIN is encrypted to the recipients the person already holds, so it adds protection only once their software identity is retired or absent; `--no-store-pin` turns it off.
`--mirror-to-store` also writes the PIN and PUK to the session's secret service, or with `--store-database` to a KeePassXC database through `keepassxc-cli` with one password prompt.

### Options

```text
--serial <n>                 which card; required when two are connected
--slot <n>                   a retired slot to use instead of the first empty one
--no-store-pin               do not store the generated PIN and PUK in safix
--mirror-to-store            also write them to the session's secret service
--store-database <path>      the KeePassXC database to write them to when the
                             secret service does not answer
--pin-policy <p>             the card's PIN policy; default once
--touch-policy <p>           the card's touch policy; default cached; never is refused
--allow-disk-staging         accept a disk-backed filesystem for the proof's
                             identity source
--trust-declared-recipients  authorize declared audiences for raw age files
```

`--otp`, `--otp-slot`, `--challenge-response`, `--program-otp` and `--hmac-sha1` are recognised and refused: no OTP or challenge-response slot is written under any flag, because a programmed challenge-response slot is what opens a password database, and overwriting it ends that database.

### What it writes

On the card, the PIV credentials and one age identity.
Outside the repository, the identity's stub appended to the identity file; it holds no private key.
In the repository, the person's declaration, `.sops.yaml` and every governed file, in one commit; with the PIN stored, its ciphertext and record in a second.

### Exit status

0 once the proof succeeds.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_terminal` | There is no terminal; nothing was touched |
| `safix::no_card_connected`, `safix::cards_ambiguous` | No card, or more than one without `--serial` |
| `safix::otp_refused`, `safix::touch_policy_never` | An OTP flag, or `--touch-policy never` |
| `safix::recipients_lost` | A re-wrap took away a recipient a file had |
| `safix::no_declaration_file`, `safix::no_file_to_prove_with` | The person has no declaration this can extend, or no file the proof could open |
| `safix::ykman_unavailable`, `safix::pcscd_unavailable`, `safix::card_command_failed`, `safix::card_pin_rejected`, `safix::entropy_unreadable`, `safix::pty_unusable`, `safix::card_session_unavailable` | The card or its tools failed |
| `safix::plugin_unavailable`, `safix::plugin_failed`, `safix::plugin_stalled`, `safix::plugin_no_identity` | `age-plugin-yubikey` failed |
| `safix::store_unavailable`, `safix::store_mirror_failed`, `safix::clan_user_registration_failed`, `safix::enroll_hook_failed` | A step after the commit failed; what was committed stands |
| `safix::actor_undeclared`, `safix::scaffold_out_of_scope` | A delegation covers the person and you are not one of its managers |

See [Hardware keys](../../guides/hardware-keys.md).

## group

```text
safix group add|remove <group> <subject>
```

Edits one group's declared membership: one name inserted into or removed from the `members` list in `safix/groups/<group>.nix`, parsed before anything is staged, with `.sops.yaml` regenerated and the two committed together.

It writes no value, encrypts nothing and re-wraps nothing.
A membership change is a reason to run `safix fix`, which re-wraps every file the group's audience names, and the report says so.
`remove` takes nothing back: a subject that has been in a group has been able to read every value in that group's files, and only minting new values revokes; see [After removing access](../../guides/after-removing-access.md).

The `members` list it edits is written on one line or one name per line; a list computed elsewhere is edited by hand.
A membership that would make a cycle among groups is refused at the next evaluation, not here.

### Options

None.

### What it writes

`safix/groups/<group>.nix` and `.sops.yaml`, in one commit.

### Exit status

0 once the commit is made.

### Refusals

| Code | When |
| --- | --- |
| `safix::unknown_group`, `safix::unknown_subject` | The group or the subject is not declared; an organization is not a member |
| `safix::no_group_declaration` | The group is not declared in that file in a shape this can edit |
| `safix::unparsable`, `safix::policy_eval_after_scaffold` | The edit would not parse, or the policy could not be evaluated after it |
| `safix::actor_undeclared`, `safix::scaffold_out_of_scope` | A delegation covers the group and you are not one of its managers |

## upload

```text
safix upload <machine> --directory DIR --identity PATH
safix upload <machine> --to ADDRESS [--identity PATH] [--force] [--allow-disk-staging]
```

Seeds a machine's own ed25519 host key before its first activation, so the files already wrapped to its declared recipient can be decrypted from its first boot.
safix mints no machine identity: `--identity` names a private key the operator already holds, and the run refuses before writing anything when the recipient it derives is not the machine's declared one.

`--directory` writes `DIR/etc/ssh/ssh_host_ed25519_key` at mode `0600` and `DIR/etc/ssh/ssh_host_ed25519_key.pub` at `0644`, for `nixos-anywhere --extra-files` or installer media, and makes no connection.
The private key is then in that tree, unencrypted, until it is copied and removed.

`--to` reads the host key the address presents, unauthenticated, before writing anything.
The declared key already there is reported and nothing is written, even with `--force`.
No key presented is written given `--identity`.
A different key is refused, naming both recipients, unless `--force` and `--identity` are both given.
A write streams a tarball built in the private staging root, files at `0400` and directories at `0700` as root, and wipes the fixed destination before extracting into it.
Where no memory-backed filesystem exists the write refuses before staging anything, and `--allow-disk-staging` accepts a disk-backed one, where the private key reaches a disk.
`--directory` stages nothing and refuses `--allow-disk-staging`.

Nothing here triggers a deploy, switch or rebuild; the machine's next rebuild activates what was written.
See [Unattended hosts](../../guides/unattended-hosts.md).

### Options

```text
--directory DIR       write a pre-seed tree, touching no network
--to ADDRESS          probe the address, then report, write, or refuse
--identity PATH       the private host key the operator already holds
--force               with --identity, replace a different key the address presents
--allow-disk-staging  with --to, accept a disk-backed staging filesystem
```

### What it writes

The two key files under `DIR`, or the machine's `/etc/ssh` host key; nothing in the repository.

### Exit status

0 once the key is written, or found already in place.

### Refusals

| Code | When |
| --- | --- |
| `safix::unknown_machine`, `safix::machine_has_no_recipient` | The machine is not declared, or declares no recipient |
| `safix::upload_needs_identity` | A key would be written and `--identity` was not given |
| `safix::supplied_identity_mismatch`, `safix::presented_identity_mismatch` | The supplied key, or the one the address presents, is not the declared one |
| `safix::upload_destination_unsafe` | The destination is too shallow for the wipe-then-extract transport |
| `safix::upload_tool_unavailable`, `safix::upload_tool_failed`, `safix::upload_pipe_missing` | `ssh`, `ssh-keyscan`, `ssh-keygen`, `ssh-to-age` or `tar` failed |
| `safix::staging_not_memory_backed` | `--to` would write, no memory-backed filesystem is available, and `--allow-disk-staging` was not given |
| `safix::staging_unusable` | The staging root could not be made |
