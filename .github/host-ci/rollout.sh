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
git rm -- ':(glob)**/sibling.stamps'
source "$source_dir/rotation-database.sh"
initial=$(git rev-parse HEAD)
refuse_step() {
    if rotate 2>"$work/refusal"; then exit 1; fi
    cat "$work/refusal" >&2
    grep -F "$1" "$work/refusal"
    [[ $(cat "$work/events") == change ]]
    database both
}
# Stop after promotion, before the outbound copy. No machine may advance.
crash verify old
crash changed both
crash promoted both
mv "$PASSWORD_STORE_DIR/.gpg-id" "$work/recipient"
refuse_step pass
[[ $(git rev-parse '@{u}') == "$initial" ]]
for name in "${names[@]}"; do safix get --previous alice token | target "$name" cmp -s - "$store/token"; done
mv "$work/recipient" "$PASSWORD_STORE_DIR/.gpg-id"
crash copied both
safix get alice token | cmp -s - <(pass show alice/api | tr -d '\n')
crash installed both
target worker touch /run/block-client
for name in db web; do
    {
        printf 'Host worker web\n    Port 1\n'
        if [[ $name == db ]]; then printf 'Host db\n    Port 1\n'; fi
        cat "$work/base"
    } >"$work/config"
    refuse_step "$name"
    safix get alice token | target db cmp -s - "$store/token"
    safix get --previous alice token | target web cmp -s - "$store/token"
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
database both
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
age_confirmation
target web safix host rollback
refuse_step web
jq -e '.confirmation.since == null' "$record"
safix get --previous alice token | target web cmp -s - "$store/token"
rotate
verify
age_confirmation
crash verify both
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
crash retired new
git remote set-url origin "$work/not-an-upstream"
if rotate 2>"$work/push-refused"; then exit 1; fi
grep -F 'Push failed' "$work/push-refused"
git remote set-url origin "$work/upstream"
rotate
[[ ! -f $record && $(cat "$work/events") == $'change\nretire' ]]
database new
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
target web safix host rollback
touch "$work/block-retirement"
if safix rotate --retire --json alice token >"$work/warning" 2>"$work/err"; then exit 1; fi
jq -e '.ok == false and .result.outcome == "refused" and .result.stale == ["web"] and .result.current == ["db","worker"] and (.result.unchecked | index("pass:api"))' "$work/warning"
grep -F 'will lose access' "$work/err"
rm "$work/block-retirement"
: >"$work/calls"
safix rotate --retire --yes --offline --json alice token | jq -e '.ok and .result.outcome == "retired" and .result.current == [] and (.result.unchecked | index("db"))'
[[ ! -s $work/calls ]]
