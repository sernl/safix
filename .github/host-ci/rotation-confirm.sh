#!/usr/bin/env bash
# Source after rotation-machine.sh has enrolled the receiver and operator.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
export PATH=$SAFIX_TEST_SQL_BIN:$PATH
source "$source_dir/rotation-sql.sh"
trap 'stop; cleanup' EXIT
trap 'echo "Built-in deployment failed at $client:$LINENO" >&2' ERR
commit_fixture() {
    git add -A
    git commit -qm fixture --allow-empty
}
service() {
    local name=$1 users=$2
    cat <<EOF
[profiles.default.$name.generate.service]
type = "$client"
EOF
    if [[ $name == SOLO ]]; then echo 'unattended = true'; fi
    if [[ $name == TOKEN ]]; then echo 'uses = ["ADMIN"]'; fi
    cat <<EOF
[profiles.default.$name.generate.service.database]
host = "127.0.0.1"
port = $port
logins = [$users]
EOF
    if [[ $client == mariadb ]]; then echo 'account = "127.0.%"'; fi
    if [[ $name == TOKEN ]]; then echo 'administrator = "carol"'; fi
}
project() {
    mkdir "$work/$client"
    cd "$work/$client"
    git init -q
    git config user.name alice
    git config user.email alice@example.invalid
    cat >safix.toml <<EOF
[project]
name = "deployment"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$(cat "$work/web.pub")"
deploy_to = "web"
[rotation.daily]
every = "1d"
warn = "1h"
[profiles.default.LOGIN]
held_by = "alice"
format = "age"
shared_with = ["web"]
restart_units = ["$unit"]
EOF
    for name in TOKEN SOLO ADMIN; do
        cat >>safix.toml <<EOF
[profiles.default.$name]
held_by = "alice"
format = "age"
type = "hex"
EOF
        if [[ $name != ADMIN ]]; then
            echo 'rotation = "daily"' >>safix.toml
            printf 'shared_with = ["web"]\nrestart_units = ["%s"]\n' "$unit" >>safix.toml
        fi
    done
    commit_fixture
    safix fix --yes
    commit_fixture
    # First installation never notifies a unit. Publish a predecessor so the
    # baseline carries real restart evidence for every credential document.
    for name in token login solo admin; do
        openssl rand -hex 32 | tr -d '\n' | safix set alice "$name"
    done
    safix fix --yes
    commit_fixture
    if $managed; then build_generation seed; activate seed; else safix deploy web; fi
    printf initial | safix set alice token
    printf blue | safix set alice login
    printf authority | safix set alice admin
    printf single | safix set alice solo
    safix fix --yes
    commit_fixture
    {
        echo '[profiles.default.TOKEN.automatic_retirement]'
        echo 'after = "1h"'
        echo 'machine_stores_only = true'
        echo '[profiles.default.TOKEN.generate.files.LOGIN]'
        echo 'output = "login"'
        service TOKEN '"blue", "green"'
        service SOLO '"solo"'
        service ADMIN '"carol"'
    } >>safix.toml
    commit_fixture
    if $managed; then build_generation initial; activate initial; else safix deploy web; fi
    installed token
    installed login
}
installed() { safix get alice "$1" | remote cmp -s - "$store/$1"; }
interrupted() {
    local shim status=0
    shim=$(mktemp -d)
    cat >"$shim/git" <<'SH'
#!/bin/bash
set -eu
git "$@"
if [[ " $* " == *' commit '* && " $* " == *'/token.age '* ]]; then
    [[ $PPID == "$SAFIX_TEST_OPERATOR" ]]
    kill -KILL "$PPID"
fi
SH
    chmod 700 "$shim/git"
    SAFIX_GIT=$shim/git bash -c 'export SAFIX_TEST_OPERATOR=$$; exec safix rotate --yes --deploy --json alice token' || status=$?
    [[ $status == 137 ]]
    printf initial | remote cmp -s - "$store/token"
    printf blue | remote cmp -s - "$store/login"
    echo "$client interrupted after database change, before delivery"
}
named() { safix rotate --yes --deploy --json alice token; }
both() {
    safix get --previous alice token | probe blue allow
    safix get alice token | probe green allow
}
refuse() {
    if named >"$work/refusal" 2>&1; then exit 1; fi
    grep -q web "$work/refusal"
    grep -q 'resume retirement with safix rotate --deploy alice token' "$work/refusal"
    both
}
confirm() {
    named | jq -e '.result.waitingUntil != null'
    installed token
    installed login
    jq -e '.confirmation.machines.web | keys | map(split("/") | last) | sort == ["login.age", "token.age"]' "$record"
    both
}
# Only the local unsigned test record is aged. The receiver clock never changes.
age_receipt() {
    jq '.confirmation.since = 1' "$record" >"$work/aged"
    mv "$work/aged" "$record"
    commit_fixture
}
redeploy() {
    if $managed; then activate pair; remote systemctl restart client.service; else safix deploy web; fi
}
due() { safix rotate --yes --due --deploy; }
status() {
    local rc=0
    safix deploy --status web --json >"$work/status" || rc=$?
    [[ $rc == 1 ]]
    jq -e '.ok == false and .machines[0].status == "unknown"' "$work/status"
    jq -e ".machines[0].values | $1" "$work/status"
    rc=0
    safix deploy --status web >"$work/state" || rc=$?
    [[ $rc == 1 ]]
    grep -Fi "$2" "$work/state"
}
updates() {
    psql -X -w -qAt -U alice -d postgres -p "$port" -h "$data" \
        -c "SELECT pg_stat_get_tuples_updated('pg_authid'::regclass)"
}
single() {
    local count=0 after
    if [[ $client == postgresql ]]; then count=$(updates); fi
    safix rotate --yes --deploy --json alice solo >"$work/single"
    jq -e '.result.action == "rotate"' "$work/single"
    after=$(git rev-parse HEAD)
    if $managed; then
        jq -e '.result.waitingForRebuild == ["web"] and (.result.next | contains("safix deploy --status web") and (contains("repeat") | not))' "$work/single"
        # A second invocation before the rebuild can only offer delivery.
        safix rotate --yes --deploy alice solo >"$work/advice" 2>&1
        grep -F 'safix deploy --status web' "$work/advice"
        status '.status == "waitingForRebuild" and .entries == ["solo"]' 'waiting for a rebuild: solo'
        build_generation before
        activate before
        remote systemctl is-active client.service
        status '.status == "current"' 'values current; the system configuration is not compared'
    fi
    due
    [[ $(git rev-parse HEAD) == "$after" ]]
    if [[ $client == postgresql ]]; then [[ $(updates) == "$((count + 1))" ]]; fi
    installed solo
    safix get alice solo | probe solo allow
    printf single | probe solo deny
    echo "$client single login changed only once"
}
configuration() {
    cat >>safix.toml <<'EOF'
[profiles.default.EXTRA]
held_by = "alice"
shared_with = ["web"]
format = "age"
EOF
    commit_fixture
    openssl rand -hex 32 | safix set alice extra
    safix fix --yes
    commit_fixture
    status '.status == "waitingForRebuild" and .entries == ["extra"]' 'waiting for a rebuild: extra'
}
exercise() {
    echo "$client single login"
    single
    safix rotate alice admin
    safix get alice admin | probe carol allow
    printf authority | probe carol deny
    before=$(git rev-parse HEAD)
    interrupted
    if $managed; then
        named | jq -e '.result.waitingForRebuild == ["web"] and (.result.next | contains("repeat"))'
        build_generation pair
        activate pair
    fi
    record=$(git ls-files ':(glob)**/token.safix-rotation')
    confirm
    named | jq -e '.result.waitingUntil != null'
    both
    echo "$client rotate the authority again before retirement"
    safix rotate alice admin
    safix get alice admin | probe carol allow
    age_receipt
    if $managed; then activate before; else remote safix host rollback; fi
    printf blue | remote cmp -s - "$store/login"
    printf initial | remote cmp -s - "$store/token"
    refuse
    jq -e '.confirmation.since == null' "$record"
    echo "$client rollback preserved both logins"
    block
    if $managed; then activate pair || true; remote systemctl is-failed client.service; fi
    refuse
    unblock
    redeploy
    confirm
    echo "$client failed restart preserved both logins"
    age_receipt
    # Deploy a real but mixed generation from a second checkout: the current
    # password and the previous encrypted login, including its age audience.
    (
        git clone -q . "$work/$client-mixed"
        cd "$work/$client-mixed"
        git config user.name alice
        git config user.email alice@example.invalid
        git restore --source="$before" -- ':(glob)**/login.*'
        commit_fixture
        if $managed; then build_generation mixed; activate mixed; else safix deploy web; fi
    )
    installed token
    printf blue | remote cmp -s - "$store/login"
    refuse
    jq -e '.confirmation.since == null' "$record"
    echo "$client password alone did not authorize retirement"
    redeploy
    confirm
    age_receipt
    due
    [[ ! -f $record ]]
    installed token
    installed login
    safix get alice token | probe green allow
    printf initial | probe blue deny
    echo "$client automatic retirement OK"
    if $managed; then configuration; fi
}
for client in postgresql mariadb; do
    if [[ $platform == macos && $client == mariadb ]]; then break; fi
    start
    project
    exercise
    stop
done
