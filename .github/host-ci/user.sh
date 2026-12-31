#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
work=$(mktemp -d)
uid=$(id -u)
account=$(id -un)
if [[ $(uname) == Darwin ]]; then
    runtime=/private/var/run/safix-user-$uid
    sudo "$(command -v safix)" host setup --user-store "$account" --yes
else
    sudo loginctl enable-linger "$account"
    sudo systemctl start "user@$uid.service"
    runtime=/run/user/$uid
    export XDG_RUNTIME_DIR=$runtime
    export DBUS_SESSION_BUS_ADDRESS=unix:path=$runtime/bus
fi
mkdir "$work/repo"
cd "$work/repo"
git init -q
git config user.name fixture
git config user.email fixture@example.invalid
safix host setup alice --user --generate-key --rotate "$PWD" --yes
export SAFIX_AGE_KEY_FILE=$HOME/.local/state/safix/host/identity.txt
cat >safix.toml <<EOF
[project]
name = "personal"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[profiles.default]
TOKEN = { held_by = "alice", format = "age" }
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
for attempt in first second; do
    openssl rand -hex 32 | tr -d '\n' | safix set alice token
    safix bundle alice --user --output "$work/$attempt"
    safix host update --user --from "$work/$attempt"
    safix get alice token | cmp - "$runtime/safix/token"
done
safix host rollback --user
if safix get alice token | cmp -s - "$runtime/safix/token"; then exit 1; fi
safix host rollback --user
sign_installation --user alice
safix bundle alice --user --output "$work/signed"
SAFIX_TRUSTED_ROSTER="$roster" approve host trust --user --from "$work/signed"
safix get alice token | cmp - "$runtime/safix/token"
openssl rand -hex 32 | tr -d '\n' | safix set alice token
safix bundle alice --user --output "$work/rotated"
safix host update --user --from "$work/rotated"
safix host rollback --user
if safix get alice token | cmp -s - "$runtime/safix/token"; then exit 1; fi
safix host rollback --user
for old in first signed; do
    if safix host update --user --from "$work/$old"; then exit 1; fi
    safix get alice token | cmp - "$runtime/safix/token"
done
rm "$runtime/safix/token"
if [[ $(uname) == Darwin ]]; then
    launchctl print "gui/$uid/org.safix.rotate" >/dev/null
    launchctl kickstart "gui/$uid/org.safix.install"
    for _ in {1..20}; do
        if [[ -s $runtime/safix/token ]]; then break; fi
        sleep 1
    done
else
    systemctl --user is-enabled safix-rotate.timer
    systemctl --user is-active safix-rotate.timer
    systemctl --user restart safix.service
fi
safix get alice token | cmp - "$runtime/safix/token"
safix host remove --user --yes
[[ ! -L $runtime/safix && ! -d $runtime/safix.d && -f $SAFIX_AGE_KEY_FILE ]]
if [[ $(uname) == Darwin ]]; then
    sudo "$(command -v safix)" host remove --user-store "$account" --yes
    [[ ! -d $runtime ]]
fi
