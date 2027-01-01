## Why

Users need to know which files, commands and automation they can carry across a release.
Testing a reader only with its own writer cannot reveal an incompatible change to both.

## What Changes

- Publish the 1.x compatibility and deprecation policy and the limits of mixing earlier versions.
- Compare current public interfaces with reviewed records and exercise upgrades with published commands in disposable projects and host state.

## Capabilities

### New Capabilities

- `release-compatibility`: public interfaces and release-to-release upgrade checks.

## Impact

Contributor checks and documentation change.
No command, declaration or storage format changes.
