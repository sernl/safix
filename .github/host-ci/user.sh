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
if safix host trust --user --forget; then exit 1; fi
state=${SAFIX_AGE_KEY_FILE%/*}
printf '{' >"$state/journal.tmp"
safix host boot --user
safix get alice token | cmp - "$runtime/safix/token"
if safix host update --user --from "$work/first"; then exit 1; fi
approve host trust --user --forget
safix host boot --user
safix get alice token | cmp - "$runtime/safix/token"
safix host update --user --from "$work/first"
if [[ $(uname) == Linux ]]; then
    mkdir -p "$work/scale/repo"
    cd "$work/scale/repo"
    git init -q
    git config user.name fixture
    git config user.email test@example.invalid
    age-keygen -y "$SAFIX_AGE_KEY_FILE" >../recipient
    cat >safix.toml <<EOF
[project]
name = "scale"
revision = "1.0"
[users.alice]
recipient = "$(<../recipient)"
[profiles.default]
EOF
    mkdir -p secrets/safix/users/alice
    for n in {1..200}; do
        printf 'DOCUMENT%d = { held_by = "alice", format = "age" }\n' "$n" >>safix.toml
        openssl rand -hex 16 | age -R ../recipient >"secrets/safix/users/alice/document$n.age"
    done
    git add -A
    git commit -qm 'declare 200 documents'
    sign_installation --user alice
    safix bundle alice --user --output ../bundle
    safix host trust --user --from ../bundle --trusted-roster "$roster"
    safix host update --user --from ../bundle
    python3 - <<'PY'
import json, pathlib, subprocess, time

assert len(json.loads(pathlib.Path('../bundle/bundle.json').read_bytes())['proof']['statements']) == 200
# Status takes the boot path through the accepted bundle and stops before decryption.
for verb in ('status', 'boot'):
    start = time.monotonic()
    subprocess.run(['safix', 'host', verb, '--user'], check=True)
    print(f'200 signed documents: {verb} {time.monotonic() - start:.3f} s')
PY
    safix get alice document200 | cmp - "$runtime/safix/document200"
fi
safix host remove --user --yes
[[ ! -L $runtime/safix && ! -d $runtime/safix.d && -f $SAFIX_AGE_KEY_FILE ]]
if [[ $(uname) == Darwin ]]; then
    sudo "$(command -v safix)" host remove --user-store "$account" --yes
    [[ ! -d $runtime ]]
fi
