# Compatibility

Starting with 1.0, you can upgrade to any later 1.x release without converting a working project, rewriting secrets or reinstalling a machine.
This promise applies equally to flakes and `safix.toml`, on Linux and macOS.
It does not extend back to 0.x.
For those releases, check the [changelog](../../CHANGELOG.md) and the [upgrade guide](../guides/upgrading-to-0-9.md).

## What stays compatible in 1.x

- **Declarations.** Existing [safix.toml](declaration-file.md) files keep their meaning, including defaults and `project.revision`.
  That revision identifies the declaration language, not the installed command.
  Do not change it just because you upgraded.
  The same rule covers [flake.safix.*](declarations.md) and the [module and profile options](profile-options.md).
- **Commands.** Existing [commands, flags and exit statuses](cli.md) keep their meaning, as do [refusal codes](refusals.md) and finding codes.
  Branch on the code, not the message.
- **Automation.** Existing [JSON reports and schemas](json-output.md) keep their fields, types and meanings.
  A published schema describes the release it ships with.
  When reading a later 1.x report, check `schema` and ignore unknown fields instead of validating against an older schema.
  New optional fields are compatible additions.
  A new value for an existing field such as a status counts as an addition only where the [JSON reference](json-output.md#versions-and-stable-fields) says the list can grow.
- **Stored files.** Every later 1.x reads what earlier 1.x releases wrote.
  This includes the secrets layout, SOPS and raw age files, public outputs, generator definitions, timestamps, audience records, vault names, `.sops.yaml` rules and the signed records in `.safix/`.
  Reading a project does not convert it.
- **Machines.** A newer machine can take an older [bundle](cli/hosts.md), boot from existing state, accept updates and roll back to a retained installation.
  The same checks on identity, signatures and replay still apply.
  Rolling back a bundle does not roll back trust.
- **Migration.** A later 1.x can execute an earlier [migration plan](migration-plan.md) without changing its sources, destinations or recipients.

## Mixing versions

Keep the project on features understood by the oldest reader, including CI and scheduled jobs.
Update readers first, then writers, then enable new features.
For deployment, upgrade the receiving machine before sending a bundle that needs a new feature.
A newer workstation can still send an older machine a bundle in a format both understand.

A 1.x reader that cannot interpret a newer format must name the unsupported format or field and refuse before changing anything.
Upgrade the reader or use a compatible project revision or bundle.
Never strip a version, signature or unknown field to get past the refusal.

### What older releases can miss

Do not rely on a refusal from 0.8.0 or 0.9.0.
Both can overlook a generator definition with an unfamiliar tag or rewrap raw age ciphertext as if its audience record were missing.
Merge can carry an unfamiliar definition or report no timestamp instead of refusing it.
Two-way sync checks an agreement only when the values differ, so a bootstrap can overwrite it.
Clan can report a conflict rather than identify an unfamiliar agreement.
Merge does not know the saved credentials of a [service rotation](../guides/rotating-secrets.md#change-a-password-at-the-service) and can separate them from their entry.
An unfamiliar card custody field can be ignored and a new state mistaken for a pending change.
A registered Git merge driver can ignore additional layout fields.
The 0.9.0 installer can ignore additional fields in a retirement receipt, including a version.
The 0.8.0 command does not verify signatures: it rejects a flake placement with a `statement` field rather than checking the signature.
Upgrade everyone before [requiring signatures](../guides/signing.md).

### How readers handle a newer format

| Stored data | What happens when this release cannot read the format |
| --- | --- |
| `safix.toml` and flake settings | An unsupported revision or field fails declaration parsing or Nix evaluation. |
| Generator definitions and raw age audiences | Check, generation, repair and merge refuse unsupported records they use with `safix::record_unsupported`. The old v1 definition cannot establish drift. |
| Creation and update times | Reads refuse with `safix::stamp_record_unparsable`; moving or merging an unfamiliar format stops with `safix::record_unsupported`. |
| Sync and clan agreements | Two-way sync refuses an unfamiliar agreement with `safix::sync_memory_unreadable` or, for clan, `safix::record_unsupported`. |
| Service rotations in progress | Every command that reads one refuses an unsupported version with `safix::record_unsupported`. |
| Card custody | Enrollment stops with `safix::card_record_unreadable` before changing the card. |
| Roster, statements, signed declarations and machine plans, clone trust | Signature checks reject unsupported versions or unexpected fields with `safix::signing_refused`. |
| Bundles and installer manifests | The machine refuses with `safix::bundle_version_unknown` or `safix::manifest_version_unknown`. |
| Host setup and deployment index | The machine rejects unexpected fields rather than guessing the installed generation. |
| Retirement receipts and placed copies | Retirement reads the unversioned 0.9 receipt as version 1 and refuses another version. The list of placed copies must remain an array of paths. |
| Migration plans and interrupted migration journals | `safix::migration_refused` stops the migration. A migration receipt is a report, not an input. |
| Access log | The reader reports the unreadable line and continues with later lines. |
| Merge driver | Re-register the driver after upgrading if its stored layout is unreadable. |

Git tracks vault pointers and lock files; safix does not assign those files a format version.
Sops and age interpret the encrypted files themselves.

## Deprecation and exceptions

The changelog and the affected reference page will name a deprecated feature, its replacement and how to switch.
The old form keeps working for the rest of 1.x.
Removal or an incompatible change requires a new major release.
A security fix can refuse an unsafe operation that previously succeeded.
Stored values stay readable, or the release notes explain how to recover them before upgrading.
The release notes will explain the risk and the remedy.

The Rust library API, human-readable output and wording of messages are outside this promise.
So are sync services explicitly marked experimental.
