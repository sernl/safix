#!/bin/sh
# Sourced in the disposable scheduled checkout on all three service managers.
[ "$SAFIX_HOST_CI" = disposable ] || exit 1
mkdir -p "$HOME/.config/sops/age"
ln -s "$SAFIX_AGE_KEY_FILE" "$HOME/.config/sops/age/keys.txt"
cat >>safix.toml <<'TOML'
[rotation.daily]
every = "1d"
warn = "1d"
[profiles.default.BROKEN]
held_by = "alice"
rotation = "daily"
generate.script = ': > "$out/broken"; exit 42'
[profiles.default.GOOD]
held_by = "alice"
rotation = "daily"
type = "hex"
generate = true
TOML
git commit -qam 'Schedule two independent credentials'
safix fix --yes
git add -A
git commit --allow-empty -qm policy
