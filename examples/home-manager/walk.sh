#!/usr/bin/env bash
# The commands README.md shows for this flake, from a fresh copy of it to a
# value home-manager can install. Each region marked `# --8<-- [start:<name>]`
# is a block README.md quotes; the line between them stands in for editing
# alice's recipient into secrets.nix.
#
# Run it in a copy of this directory whose `safix` input names safix itself
# rather than `path:../..`, with a git identity configured and `safix`, `nix`
# and `git` on PATH. `set` asks for the value twice on the terminal with echo
# off, so the token is in no argument, no environment variable and no shell
# history.
set -euo pipefail

# --8<-- [start:identity]
git init && git add .
safix keygen --kind age
# --8<-- [end:identity]

# A redirect rather than `sed -i`, whose argument differs between GNU and macOS.
sed "s/age1exampleaaa0*/$(safix keygen --show)/" secrets.nix >secrets.nix.new
mv secrets.nix.new secrets.nix

# --8<-- [start:value]
safix fix
git add . && git commit -m "alice: declarations and recipient policy"
safix set alice nix-access-tokens
safix check
# --8<-- [end:value]
