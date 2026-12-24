# Proposal

## Why

sops-nix's templates take `file`, a path holding the template text, and `name`, the rendered file's name.
safix's templates took only inline `content` and used the attribute name.

## What Changes

- `safix.templates.<name>.file` names a file whose text is read at evaluation in place of `content`; setting both, or neither, is refused at evaluation.
- `safix.templates.<name>.name` sets the rendered file's name, defaulting to the attribute name; two templates with one name are refused.
- `content` now defaults to `file`'s text or empty, where it had no default; this is breaking only for a configuration that relied on the missing default to fail.
- sops-nix defaults a template's group to the owner's primary group; safix keeps root, as for an entry.

## Impact

- `modules/consume/common.nix`; `docs/reference/profile-options.md`; `docs/guides/templates-and-services.md`.
