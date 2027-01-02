---
title: "Commands: people and identities"
---

This page describes `keygen`, `identity`, `adduser`, `removeuser`, `enroll`, `group` and `upload`, the subcommands that create identities and change who is declared.
What every subcommand shares is in [Command reference](../cli.md), and the model behind them in [Custody](../../concepts/custody.md).

The commands work with either nix or `safix.toml`.
With `extends` or a flake that reads a declaration file, [the source of each declaration](../declarations.md#flakesafixdeclarationfile) determines which file is edited.

## Delegation

`flake.safix.organizations.<o>.managers` names the people who scaffold for an organization, and a person's own `flake.safix.users.<u>.managedBy` consents to that.
Where both are declared, `enroll`, `group` and `rotation` accept those managers and refuse anybody else, judged against the identity the resulting commit will carry; there is no flag naming somebody else, so a scaffold and its attribution cannot disagree.

These refusals bind the cooperative path and are not authorization.
Anyone who can commit can edit the declarations by hand, evaluation refuses structure rather than people, and no delegation record places a key in any audience.
A person no organization manages is scaffolded by whoever can commit.

## keygen

```text
safix keygen [--for-someone-else] [--hybrid|--classic] [<user>]
safix keygen --show
safix keygen --kind age [--hybrid|--classic]
safix keygen --kind pgp --uid <identity> [--expires <2y>]
```

Mints an age identity with `age-keygen` and appends it to the managed identity file, `SAFIX_AGE_KEY_FILE` or `$XDG_CONFIG_HOME/sops/age/keys.txt`, then prints the public recipient and what to do with it.
On macOS, where `XDG_CONFIG_HOME` is unset and an identity file exists under `~/Library/Application Support` and none under `~/.config`, it appends to that one, because safix reads one identity file and a new one would hide the identities already held.
The private half is never printed.
It appends and never truncates: sops tries every identity in the file, so a second identity beside a first works, and overwriting would lose the key to everything the first opens.
The identity is in that file unencrypted, protected by its mode `0600`.
A file you have encrypted with `age -p` yourself is read at a terminal, but nothing is appended to it; see [Passphrase-encrypted identity files](../environment.md#passphrase-encrypted-identity-files).

Run it on your own machine, as yourself.
Minting another person's identity means holding their private key, so it takes `--for-someone-else`.
An existing SSH key works instead: `ssh-to-age < ~/.ssh/id_ed25519.pub` prints its age recipient, and `safix.identity.sshKeyPaths` names the private half.

The `--kind` forms need no repository.
An age identity is hybrid by default: X25519 combined with ML-KEM-768, minted with `age-keygen -pq=true`, whose recipient is `age1pq1` followed by 1952 characters.
`--classic` mints a classic X25519 identity with `-pq=false` instead, whose recipient is `age1` followed by 58 characters; `--hybrid` names the default.
Each hybrid recipient adds about 4.8 KB of metadata to every sops file wrapped to it, against about 0.57 KB for an X25519 one (measured with sops 3.13.3: one key's `sops.age` list is 4,814 bytes for a hybrid recipient and 570 bytes for an X25519 one), and every reader of such a file needs sops 3.12.0 or later, or age 1.3.0 or later.
A native-age file cannot be encrypted to hybrid and classic recipients at once, so a person who shares one with a machine or holds a hardware recovery key needs `--classic`; see [Hybrid post-quantum recipients](../../concepts/custody.md#hybrid-post-quantum-recipients).
`keygen` runs the `age-keygen` that `SAFIX_AGE_KEYGEN` names, or the first on `PATH`, and asks it for the kind by name: `-pq=true` for a hybrid identity and `-pq=false` with `--classic`.
Asking by name matters because the unflagged default differs between versions: age 1.3 mints a classic identity and age 1.4 a hybrid one.
The recipient minted is read back before anything is appended, and an identity of the other kind is refused with `safix::keygen_kind_mismatch`, naming both kinds, so an `age-keygen` older than 1.3.0, which has no `-pq` and mints classic identities alone, can mint only with `--classic`.
The Nix-wrapped `safix` sets `SAFIX_AGE_KEYGEN` to the `age-keygen` of the age it was built with.

`--kind pgp` makes an expiring Ed25519 certification primary key and a Curve25519 encryption subkey in the protected keyring, `SAFIX_GNUPGHOME` or `$XDG_DATA_HOME/safix/gnupg`, and pinentry asks for the passphrase.
Existing compatible keys are not weakened or replaced.
Key files are mode `0600` and private directories `0700`; symlinked paths, paths inside the repository and Nix-store paths are refused.
Back the key up with `safix identity backup` before relying on it.

`--show` prints the recipient of the identity already minted here and mints nothing.

On macOS, when the file written is not the one standalone sops reads by default and `SOPS_AGE_KEY_FILE` does not already name it, `keygen` also prints an `export SOPS_AGE_KEY_FILE='<file>'` line for standalone sops and clan's sops backend.
clan's age backend reads `AGE_KEYFILE` instead; see [Which identity decrypts](../environment.md#which-identity-decrypts).

### Options

```text
--for-someone-else   mint an identity for a person who is not you
--show               print the recipient of the identity already minted here
--kind age|pgp       which key profile to mint, with no repository
--hybrid             mint a hybrid post-quantum identity, the default
--classic            mint a classic X25519 identity instead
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
| `safix::identity_file_encrypted` | The identity file is encrypted with a passphrase; nothing was minted or appended |
| `safix::key_management` | A precondition of key custody failed, such as an unsafe path or mode |
| `safix::usage` | `--hybrid` or `--classic` with `--show` or `--kind pgp`, or both at once |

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

Declares a person who holds nothing yet, regenerates `.sops.yaml` and commits the two files together.
Then the optional hook (`onboarding_hook` in TOML or [`flake.safix.onboardingHook`](../declarations.md#flakesafixonboardinghook) in nix) receives the name, the recipient and every `--host` as its arguments.
The plan is confirmed on standard input before anything is written.

`<recipient>` is theirs: an age recipient (X25519 or hybrid post-quantum), an SSH public key, or `pgp:FULL_UPPERCASE_FINGERPRINT`.
Only its shape is checked; whether anyone holds the private half cannot be known from here.
An SSH key with a comment is passed as one quoted argument.
A recipient that needs a physical touch is refused for this field, because activation decrypts with nobody present; it belongs in that person's [`recoveryRecipients`](../declarations.md#flakesafixusersnamerecoveryrecipients).

`adduser` mints nothing: key creation is `keygen`, run by the person on their own machine.
It gives the person nothing to hold either.
Their first secret is a name with `held_by` or `carried_by` in TOML or under `private` or `carries` in nix, then `safix fix` to write the creation rule, then `safix set`.

### Options

```text
--host <hostname>   passed to the onboarding hook; repeatable
--yes               answer the confirmation in advance
```

### What it writes

`[users.<name>]` in `safix.toml` or `safix/users/<name>.nix`, and `.sops.yaml`, in one commit.
The hook runs after the commit, and whatever it writes is its own to stage.

### Exit status

0 once the commit is made and the hook, if any, succeeded.

### Refusals

| Code | When |
| --- | --- |
| `safix::bad_user_name` | The name is outside `[a-z0-9][a-z0-9_-]*` |
| `safix::bad_recipient`, `safix::hardware_recipient` | The recipient is malformed or of an age plugin type safix does not enrol, or needs a card |
| `safix::already_declared`, `safix::scaffold_exists` | The person is already declared, or the file exists and declares no person |
| `safix::host_without_hook`, `safix::host_needs_hostname` | `--host` was given with no hook configured, or with no hostname after it |
| `safix::scaffold_declined` | The confirmation was declined |
| `safix::unparsable`, `safix::policy_eval_after_scaffold` | The written file does not parse, or the policy could not be evaluated after it; nothing was committed |
| `safix::hook_failed` | The hook exited non-zero, after the commit |

## removeuser

```text
safix removeuser <name> [--successor <user> | --discard-entries] [--dry-run] [--yes]
```

Removes a person from literal declarations and reports the entries they could read.
Run it from a clean checkout as someone else with access to the affected files.
The command checks the login name, Git author name and, for a signed project, the signer name.
It also compares the public recipients derived from the session's age identity file.
It asks separately if a recipient matches or it cannot tell without unlocking a key or consulting an external identity source.
It reports computed declarations that need a manual edit rather than guessing how to change them.

### Options

- `--successor` transfers held entries and required ownership to another declared reader.
- `--discard-entries` deletes entries held only by that person instead of transferring them.
- `--dry-run` shows the plan without publishing it.
- `--yes` skips the ordinary confirmation, not a possible lockout or a signed project's review.

### What it writes

The command commits the edited declarations, policy, affected encrypted files, records and approvals.
A separate vault gets its own commit.
The replacement list in `.safix/exposures.json` records the time of removal and a unique event identifier, using opaque entry identifiers for a vault.
It stores no values or value digests.
A write settles an exposure only when safix can compare the previous value in memory and the value changes.
Concurrent edits to this record conflict in Git.
Resolve them by keeping every outstanding replacement.

### Exit status

0 for a successful preview or publication.
Success does not revoke a copy of an old value.
Follow [After removing access](../../guides/after-removing-access.md) to finish the replacements.

### Refusals

`safix::removal_refused` names the unsafe transfer, ambiguous declaration or ownership problem to resolve.
You cannot remove yourself, leave an entry unreadable or leave a signed project without an unrestricted signer.

## enroll

```text
safix enroll [<user>] [--serial <n>] [--slot <n>] [--no-store-pin]
             [--mirror-to-store] [--store-database <path>]
             [--pin-policy <p>] [--touch-policy <p>] [--allow-disk-staging]
             [--trust-declared-recipients]
safix enroll [<user>] --plugin <name> [--identity <file>]
             [--recipient <age1...>] [--anchor <name>] [--allow-disk-staging]
             [--trust-declared-recipients]
```

Takes one hardware key from a blank card to a proven recovery identity for the person.
Before selecting a card it inspects every governed file and refuses recipients the declarations do not name; raw age files need `--trust-declared-recipients`, which authorizes the declared roster without verifying a previous one.

Before anything on the card changes, it makes every check that needs no change to the card:

- the PIN policy, touch policy and slot are ones the plugin accepts;
- `flake.safix.enrollHook`, when declared, evaluates;
- the person's declaration exists and does not already name this card;
- `age-plugin-yubikey` reports a 0.5 release;
- the card's own report is read, and a slot named with `--slot` is empty;
- the staging root is established, and custody's record for the serial is read.

A refusal at any of these changed nothing on the card.

It provisions PIV access only on a card that itself reports its factory PIN and PUK.
The generated PIN and PUK are committed to the person's own safix secret, named for the serial, as a pending record before the card is changed.
Then `ykman` generates a random management key on the card under the PIN, the PUK and the PIN are changed, and the record is marked current.
A run that stops in between leaves the pending record, and the next run finishes from it without generating new values.
A card that does not report both defaults is not re-provisioned: its PIN comes from custody's record, or is asked for once without echo.

It then generates an age identity in the first retired slot the card reports empty, which is where you touch the card.
When custody holds a record for the card, the slot is noted in it before the plugin runs and the note is cleared once the identity file holds the block.
A card whose PIN custody does not hold keeps the note in `$XDG_STATE_HOME/safix/enroll/<serial>`, mode `0600`, holding the serial and the slot only.
A run that stops in between leaves the note, and the next run reads that slot's identity back from the card rather than generating a second key.
A run stopped before the card wrote the key's certificate leaves a key the plugin cannot read; the next run generates into the noted slot again, replacing a key nothing was encrypted to.
A slot without a certificate is otherwise used only when `ykman piv keys info` reports no key in it, which needs firmware 5.3 or later; on older cards such a key cannot be seen without the PIN.
It appends the identity's stub to the identity file `keygen` appends to, adds the card's recipient to the person's `recoveryRecipients`, regenerates `.sops.yaml`, re-wraps every governed file, and commits.
In TOML the recipient goes in `[users.<user>.recovery_recipients.<anchor>]` as `key`, and the optional hook is `enroll_hook`.
It registers the recipient with clan when `flake.safix.bridge.clanFlake` is set, runs the hook, and proves the result by opening one governed file in the person's audience with the card's stub as the only identity reachable.

Everything is additive: a recipient is appended, an identity block is appended, a name is declared.
A re-wrap that dropped a recipient a file had before the run is refused rather than committed.
A second card for the same person is this verb run again.
Running it again for a card the committed declaration names is refused, and the refusal prints the commands that repeat only the proof; `--slot` with an empty slot asks for an additional identity instead.
A run whose declaration commit did not land is not refused: the next run commits it.

The stored PIN is encrypted to the recipients the person already holds, so it adds protection only once their software identity is retired or absent.
`--no-store-pin` refuses a card that would need new access, because a card must never hold a PIN that custody does not.
`--mirror-to-store` also writes the PIN and PUK to the session's secret service, or with `--store-database` to a KeePassXC database through `keepassxc-cli` with one password prompt.

### Another plugin's key

`--plugin <name>` enrolls the key of an age plugin the declarations name in `flake.safix.agePlugins` or `[age_plugins]`, such as `tpm`, `fido2-hmac` or `se`, instead of a card.
The plugin's own tool makes the identity, so nothing is provisioned and no terminal of safix's own is needed.
The identity comes from `--identity <file>`, an identity file the plugin wrote; from `--recipient <age1...>`, for a plugin whose default identity decrypts (`age -d -j <name>`); or from the plugin's declared `generate` arguments, run with your terminal on its standard input and error and its standard output read and printed nowhere.
Its identity line is appended to the identity file `keygen` appends to, its recipient is added to the person's `recoveryRecipients` under `--anchor` or `<plugin>-<first eight characters of the recipient's data>`, and the re-wrap, commit, clan, hook and proof run as they do for a card; the hook receives the anchor where a card's run gives its serial.
A tagged recipient is enrolled only for a plugin release that opens `p256tagv2` stanzas; see [Hardware keys](../../guides/hardware-keys.md#other-age-plugins).
The card flags are refused beside `--plugin`.

### Options

```text
--serial <n>                 which card; required when two are connected
--slot <n>                   a retired slot, 1 to 20, instead of the first empty
                             one; on an enrolled card, an additional identity
--no-store-pin               refuse a card that would need new access instead
                             of holding its PIN and PUK in safix
--mirror-to-store            also write them to the session's secret service
--store-database <path>      the KeePassXC database to write them to when the
                             secret service does not answer
--pin-policy <p>             never, once or always; default once
--touch-policy <p>           always or cached; default cached; never is refused
--allow-disk-staging         accept a disk-backed filesystem for the proof's
                             identity source
--trust-declared-recipients  authorize declared audiences for raw age files
```

`--otp`, `--otp-slot`, `--challenge-response`, `--program-otp` and `--hmac-sha1` are recognised and refused: no OTP or challenge-response slot is written under any flag, because a programmed challenge-response slot is what opens a password database, and overwriting it ends that database.

### What it writes

On the card, the PIV credentials when it reported its factory ones, and one age identity.
Outside the repository, the identity's stub appended to the identity file; it holds no private key.
In the repository, when the card is provisioned, the custody declaration and the record as a pending commit, one commit after the PUK, and one marking it current, all before the identity is generated.
Then the person's declaration, `.sops.yaml` and every governed file, in one commit.

### Exit status

0 once the proof succeeds.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_terminal` | There is no terminal; nothing was touched |
| `safix::no_card_connected`, `safix::cards_ambiguous` | No card, or more than one without `--serial` |
| `safix::otp_refused`, `safix::touch_policy_never`, `safix::card_option_invalid` | An OTP flag, `--touch-policy never`, or a policy or slot the plugin does not accept |
| `safix::enroll_hook_unreadable` | `flake.safix.enrollHook` is declared and could not be evaluated; nothing was touched |
| `safix::card_already_enrolled` | The declaration already names this card; the refusal names the proof-only commands |
| `safix::plugin_unsupported` | `age-plugin-yubikey` is not a 0.5 release; nothing was touched |
| `safix::card_slot_occupied` | `--slot` names a slot that already holds a key and its certificate |
| `safix::card_slot_holds_key` | `--slot` names a slot holding a key with no certificate that no run noted |
| `safix::card_custody_declined` | `--no-store-pin` on a card that reports its factory PIN and PUK |
| `safix::card_record_unreadable` | Custody's record for the serial is there and could not be read |
| `safix::recipients_lost` | A re-wrap took away a recipient a file had |
| `safix::no_declaration_file`, `safix::no_file_to_prove_with` | The person has no declaration this can extend, or no file the proof could open |
| `safix::ykman_unavailable`, `safix::pcscd_unavailable`, `safix::card_command_failed`, `safix::card_pin_rejected`, `safix::entropy_unreadable`, `safix::pty_unusable`, `safix::card_session_unavailable` | The card or its tools failed; a refused PIN spent one retry |
| `safix::plugin_unavailable`, `safix::plugin_failed`, `safix::plugin_stalled`, `safix::plugin_no_identity` | `age-plugin-yubikey` failed |
| `safix::store_unavailable`, `safix::store_mirror_failed`, `safix::clan_user_registration_failed`, `safix::enroll_hook_failed` | A later step failed; what was committed stands |
| `safix::actor_undeclared`, `safix::scaffold_out_of_scope` | A delegation covers the person and you are not one of its managers |
| `safix::plugin_is_the_card`, `safix::recipient_kind_undeclared` | `--plugin yubikey`, or a plugin the declarations do not name; nothing was touched |
| `safix::plugin_no_generator`, `safix::plugin_generate_failed`, `safix::plugin_identity_unreadable` | The plugin gave no identity to enroll; nothing was appended, declared or re-wrapped |
| `safix::plugin_anchor_unusable`, `safix::tag_recipient_plugin_unsupported` | The anchor is unusable, or the key is a tagged recipient the plugin on `PATH` cannot open; nothing was appended, declared or re-wrapped |

See [Hardware keys](../../guides/hardware-keys.md).

## group

```text
safix group add|remove <group> <subject>
```

Adds or removes one name in `members` under `[groups.<group>]` in TOML or in `safix/groups/<group>.nix`, then regenerates `.sops.yaml` and commits both files together.

It writes no value, encrypts nothing and re-wraps nothing.
A membership change is a reason to run `safix fix`, which re-wraps every file the group's audience names, and the report says so.
`remove` takes nothing back: a subject that has been in a group has been able to read every value in that group's files, and only minting new values revokes; see [After removing access](../../guides/after-removing-access.md).

`remove` deletes every occurrence of the name, including equivalent spellings of a TOML string.
In Nix, write the `members` list on one line or one name per line.
If removing the name from a multiline list would also remove another member, safix points to the lines to edit by hand.
It refuses an edit if the resulting membership differs from the change you asked for.

### Options

None.

### What it writes

The TOML file declaring the group or `safix/groups/<group>.nix`, and `.sops.yaml`, in one commit.
If a reader loses access, the commit also records the affected values in `.safix/exposures.json`.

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
The recipient is `recipient` under `[machines.<machine>]` in TOML or `flake.safix.machines.<machine>.recipient` in nix.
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
