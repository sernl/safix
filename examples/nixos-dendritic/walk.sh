#!/usr/bin/env bash
# The commands docs/guides/flake-parts.md shows for this flake, from a fresh
# copy of it to a value the host can install. Each region marked
# `# --8<-- [start:<name>]` is a block the guide quotes; the lines between
# regions stand in for what a person does by hand: editing the recipients into
# modules/alice.nix and modules/web.nix, and running ssh-to-age on web.
#
# Run it in a copy of this directory whose `safix` input names safix itself
# rather than `path:../..`, with a git identity configured and `safix`, `nix`,
# `git` and `ssh-keygen` on PATH. `set` asks for the value twice on the
# terminal with echo off, so the value is in no argument, no environment
# variable and no shell history.
set -euo pipefail

# --8<-- [start:identity]
git init && git add .
safix keygen --kind age
# --8<-- [end:identity]

# What alice reads off keygen's output, and what ssh-to-age prints on web.
alice="$(safix keygen --show)"
ssh-keygen -q -t ed25519 -N '' -C web -f ../web_host_key
web="$(ssh-to-age <../web_host_key.pub)"
sed -i "s/age1exampleaaa0*/$alice/" modules/alice.nix
sed -i "s/age1exampleweb0*/$web/" modules/web.nix

# --8<-- [start:value]
safix fix
git add . && git commit -m "web: declarations and recipient policy"
safix set alice paperless-admin-password
safix check
# --8<-- [end:value]
