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
  Check `schema` before reading a document, allow new optional fields and handle unfamiliar codes explicitly.
  If you validate every field, use the schema shipped with the command producing the report.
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

Do not assume this protection in 0.x.
For example, an unfamiliar generator record can look like no record at all, and `fix` can rewrap a raw age file if it cannot read the audience record.
The 0.8 command does not verify signatures: it rejects a flake placement with a `statement` field rather than checking the signature.
Upgrade everyone before [requiring signatures](../guides/signing.md).

## Deprecation and exceptions

The changelog and the affected reference page will name a deprecated feature, its replacement and how to switch.
The old form keeps working for the rest of 1.x.
Removal or an incompatible change requires a new major release.
A security fix can refuse an unsafe operation that previously succeeded.
Stored values stay readable, or the release notes explain how to recover them before upgrading.
The release notes will explain the risk and the remedy.

The Rust library API, human-readable output and wording of messages are outside this promise.
So are sync services explicitly marked experimental.
