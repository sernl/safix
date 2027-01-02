#!/usr/bin/env bash
set -euo pipefail
[[ $SAFIX_HOST_CI == disposable && $(id -u) != 0 ]]
cd "$1"
export SAFIX_AGE_KEY_FILE=$PWD/identity
age-keygen -o identity 2>/dev/null
cat >notify <<'SH'
#!/bin/sh
cat >"$1"
exit 1
SH
chmod 700 notify
mkdir scheduled
cd scheduled
git init -q
git config user.name alice
git config user.email alice@example.invalid
cat >safix.toml <<EOF
[project]
name = "schedule"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y ../identity)"
[profiles.default]
TOKEN = { held_by = "alice" }
EOF
git add safix.toml
git commit -qm declare
source ../rotation-pair.sh
if [[ $(uname) == Darwin ]]; then
    domain=gui/$(id -u)
    agent=/Library/LaunchAgents/org.nixos.safix-rotate.plist
    job=$domain/$(plutil -extract Label raw "$agent")
    launchctl print "$job" >/dev/null 2>&1 || launchctl bootstrap "$domain" "$agent"
    launchctl kickstart "$job"
else
    export XDG_RUNTIME_DIR=/run/user/$(id -u)
    if [[ ${2:-} == standalone ]]; then
        safix host setup alice --user --generate-key --rotate "$PWD" --yes \
            --notify "[\"/bin/sh\",\"$PWD/../notify\",\"$PWD/../outcome\"]"
    fi
    systemctl --user is-active safix-rotate.timer
    if systemctl --user start safix-rotate.service; then exit 1; fi
fi
for _ in {1..45}; do
    if [[ -s ../outcome ]]; then break; fi
    sleep 1
done
jq -e '.state == "failed" and ([.entries[].name] | sort) == ["broken", "good"]' ../outcome
git ls-files --error-unmatch ':(glob)**/good.stamps'
safix get alice good | grep -qE '^[[:xdigit:]]+$'
safix rotate --due --dry-run --json | jq -e '[.upcoming[].name] == ["good"] and [.due[].name] == ["broken"]'
