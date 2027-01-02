#!/usr/bin/env bash
# Sourced by fleet.sh with three independent installations and pinned SSH hosts.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable && $(uname) == Linux ]]
source_dir=$PWD/.github/host-ci
umask 077
export GNUPGHOME=$work/gpg PASSWORD_STORE_DIR=$work/store
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key alice@example.invalid default default never
pass init alice@example.invalid
mkdir "$work/rollout"
cd "$work/rollout"
git init -q
git config user.name alice
git config user.email alice@example.invalid
cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[rotation.daily]
every = "1d"
warn = "1h"
[profiles.default]
SIBLING = { type = "hex", generate = true, held_by = "alice", shared_with = ["db", "web"], rotation = "daily" }
[profiles.default.TOKEN]
type = "hex"
held_by = "alice"
shared_with = ["db", "web", "worker"]
rotation = "daily"
[pass]
store = "$PASSWORD_STORE_DIR"
[pass.mappings.api]
mode = "safix-to-pass"
safix = { user = "alice", name = "token" }
pass = { path = "alice/api" }
EOF
for name in "${names[@]}"; do
    printf '[machines.%s]\nrecipient = "%s"\ndeploy_to = "root@%s"\n' "$name" "$(cat "$work/$name.pub")" "$name" >>safix.toml
    echo 'templates.client = { content = "<safix:token>", restart_units = ["client"] }' >>safix.toml
    target "$name" sh -eu <<'SH'
mkdir -p /run/openrc
touch /run/openrc/softlevel
cat >/etc/init.d/client <<'UNIT'
#!/sbin/openrc-run
start() {
    test ! -f /run/block-client && cmp -s /run/safix/client /run/safix/token
}
UNIT
chmod 755 /etc/init.d/client
SH
done
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit -qm policy --allow-empty
openssl rand -hex 32 | tr -d '\n' | safix set alice token
safix generate --yes alice sibling
safix deploy --all
safix get alice token | (cd "$work" && exec python3 "$source_dir/rotation-service.py") &
issuer=$!
trap 'kill "$issuer"; cleanup' EXIT
timeout 10 bash -c 'until [[ -s $1/port ]]; do sleep .1; done' bash "$work"
port=$(cat "$work/port")
hooks() {
    for op in verify change retire; do
        printf '%s = ' "$op"
        printf "'''{ cat \"\$old\"; printf '\\\\n'; cat \"\$new\"; } | curl -fsS --max-time 5 --data-binary @- http://127.0.0.1:%s/%s'''\n" "$port" "$op"
    done
}
cat >>safix.toml <<'EOF'
[profiles.default.TOKEN.automatic_retirement]
after = "1h"
machine_stores_only = true
readers_reopen_file = false
[profiles.default.TOKEN.generate]
bytes = 32
[profiles.default.TOKEN.generate.service]
network = true
unattended = true
runtime_inputs = ["curl", "coreutils"]
EOF
hooks >>safix.toml
# The first invocation is due; later invocations must reconcile despite a fresh stamp.
stamp=$(git ls-files ':(glob)**/token.stamps')
record=${stamp%.stamps}.safix-rotation
printf 'v1 created=1 updated=1\n' >"$stamp"
git rm -- ':(glob)**/sibling.stamps'
git commit -qam 'Make the credential due'
git init --bare -q "$work/upstream"
git remote add origin "$work/upstream"
git push -qu origin HEAD
initial=$(git rev-parse HEAD)
rotate() { safix rotate --due --yes --deploy --push; }
refuse_step() {
    if rotate 2>"$work/refusal"; then exit 1; fi
    cat "$work/refusal" >&2
    grep -F "$1" "$work/refusal"
    [[ $(cat "$work/events") == change ]]
}
# Stop after promotion, before the outbound copy. No machine may advance.
mv "$PASSWORD_STORE_DIR/.gpg-id" "$work/recipient"
refuse_step pass
[[ $(git rev-parse '@{u}') == "$initial" ]]
for name in "${names[@]}"; do safix get --previous alice token | target "$name" cmp -s - "$store/token"; done
mv "$work/recipient" "$PASSWORD_STORE_DIR/.gpg-id"
target worker touch /run/block-client
for name in db web; do
    {
        printf 'Host worker web\n    Port 1\n'
        if [[ $name == db ]]; then printf 'Host db\n    Port 1\n'; fi
        cat "$work/base"
    } >"$work/config"
    refuse_step "$name"
    safix get --previous alice token | target "$name" cmp -s - "$store/token"
    safix get alice token | cmp -s - <(pass show alice/api | tr -d '\n')
done
cp "$work/base" "$work/config"
refuse_step worker
refuse_step worker
target worker safix host status --json | jq -e 'any(.installation.actions[]; .unit == "client" and .result == "failed")'
target worker rm /run/block-client
# The next deployment retries the same bundle, including the failed action.
rotate
verify
[[ $(git rev-parse '@{u}') == "$(git rev-parse HEAD)" ]]
jq -e '.version == 2 and .confirmation.since > 0 and (.confirmation.machines | keys == ["db","web","worker"])' "$record"
safix rotate --yes --deploy --json alice token | jq -e '.result.action == "resume" and .result.waitingUntil != null'
[[ $(cat "$work/events") == change ]]
jq '.confirmation.since = 4102444800' "$record" >"$work/confirmation"
mv "$work/confirmation" "$record"
git commit -qam 'Simulate a confirmation from a fast clock'
rotate
jq -e '.confirmation.since > 0 and .confirmation.since <= now' "$record"
[[ $(cat "$work/events") == change ]]
# Advance only the unsigned fixture's confirmation age, not the runner clock.
age_confirmation() {
    jq '.confirmation.since = 1' "$record" >"$work/confirmation"
    mv "$work/confirmation" "$record"
    git commit -qam 'Advance the waiting interval'
}
age_confirmation
target web safix host rollback
refuse_step web
jq -e '.confirmation.since == null' "$record"
rotate
verify
age_confirmation
# Fail after committing authorization and before revocation.
touch "$work/block-retirement"
refuse_step token
jq -e '.phase == "retiring"' "$record"
rm "$work/block-retirement"
confirmed=$(jq -r .confirmation.since "$record")
{ printf 'Host db\n    Port 1\n'; cat "$work/base"; } >"$work/config"
refuse_step db
cp "$work/base" "$work/config"
[[ $(jq -r .confirmation.since "$record") == "$confirmed" ]]
# Losing the reply to the final push cannot cause a second revocation.
git remote set-url origin "$work/not-an-upstream"
if rotate 2>"$work/push-refused"; then exit 1; fi
grep -F 'Push failed' "$work/push-refused"
git remote set-url origin "$work/upstream"
rotate
[[ ! -f $record && $(cat "$work/events") == $'change\nretire' ]]
rotate
verify
[[ $(cat "$work/events") == $'change\nretire' ]]
[[ $(git rev-parse '@{u}') == "$(git rev-parse HEAD)" ]]
# A named request first finishes an incomplete delivery, then becomes a fresh request.
target web safix host rollback
before=$(git rev-parse HEAD)
safix rotate --yes --deploy --json alice token | jq -e '.result.action == "deliver" and .result.writtenAt and .result.next == "safix rotate alice token"'
[[ $(git rev-parse HEAD) == "$before" ]]
verify
safix rotate --yes --deploy --json alice token | jq -e '.result.action == "rotate" and .result.writtenAt'
[[ $(cat "$work/events") == $'change\nretire\nchange' ]]
