#!/usr/bin/env bash
# The commands docs/guides/nix-darwin.md shows for this flake, from a fresh
# copy of it to a value the Mac can install. Each region marked
# `# --8<-- [start:<name>]` is a block the guide quotes; the lines between
# regions stand in for what a person does by hand: editing the recipients into
# secrets.nix, and running ssh-to-age on the Mac.
#
# Run it in a copy of this directory whose `safix` input names safix itself
# rather than `path:../..`, with a git identity configured and `safix`, `nix`,
# `git`, `ssh-keygen` and `ssh-to-age` on PATH. `set` asks for the value twice
# on the terminal with echo off, so the value is in no argument, no environment
# variable and no shell history.
set -euo pipefail

# --8<-- [start:identity]
git init && git add .
safix keygen --kind age
# --8<-- [end:identity]

# What alice reads off keygen's output, and what ssh-to-age prints on the Mac.
alice="$(safix keygen --show)"
ssh-keygen -q -t ed25519 -N '' -C studio -f ../studio_host_key
studio="$(ssh-to-age <../studio_host_key.pub)"
# A redirect rather than `sed -i`, whose argument differs between GNU and macOS.
sed -e "s/age1exampleaaa0*/$alice/" -e "s/age1examplestudio0*/$studio/" secrets.nix >secrets.nix.new
mv secrets.nix.new secrets.nix

# --8<-- [start:value]
safix fix
git add . && git commit -m "studio: declarations and recipient policy"
safix set alice restic-password
safix check
# --8<-- [end:value]
