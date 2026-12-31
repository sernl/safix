#!/usr/bin/env bash
# Run in an isolated copy with a fresh HOME and the host key outside the checkout.
set -euo pipefail

# --8<-- [start:identity]
git init && git add .
safix keygen --kind age
# --8<-- [end:identity]

alice=$(safix keygen --show)
ssh-keygen -q -t ed25519 -N '' -C archive -f ../archive_host_key
archive=$(ssh-to-age <../archive_host_key.pub)
sed -e "s/age1exampleaaa0*/$alice/" -e "s/age1examplearchive0*/$archive/" secrets.nix >secrets.nix.new
mv secrets.nix.new secrets.nix

# --8<-- [start:value]
safix fix
git add . && git commit -m "archive: declarations and recipient policy"
safix set alice restic-password
safix check
nix build --no-link .#systemConfigs.archive
# --8<-- [end:value]
