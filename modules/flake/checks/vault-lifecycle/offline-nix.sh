#!/usr/bin/env bash
# The `nix` the walk's `safix` runs, through SAFIX_NIX. Every evaluation and
# metadata read is real nix over the walk's own flake. `nix shell` alone is
# answered here: a build sandbox cannot realize a nixpkgs attribute, and the
# generator's tools are already on PATH, so the words after `-c` are run as
# they stand.
set -euo pipefail
if [ "${1:-}" = shell ]; then
  while [ "$1" != -c ]; do shift; done
  shift
  exec "$@"
fi
exec nix "$@"
