# Install safix through a package manager

## Why

Unpacking an archive by hand leaves users to track every installed file and replace it on upgrade.

## What Changes

Ship Debian and RPM packages, a Homebrew tap and a tested nixpkgs expression.
Offer a separate notarised Mac download when the owner supplies signing credentials.

## Capabilities

### Modified Capabilities

- `release-distribution`: package the same executable, check its origin and preserve the reproducibility record.

## Impact

The release workflow, flake, host tests and installation guides change.
Neither project declarations nor host trust rules change.
