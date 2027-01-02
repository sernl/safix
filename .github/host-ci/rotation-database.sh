#!/usr/bin/env bash
# Source after installing the first ciphertext and defining cleanup.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
pgbin=${pgbin:-$(/usr/bin/pg_config --bindir)}
pgdata=$(mktemp -d "${runtime:-/dev/shm}/rotation.XXXXXX")
pgport=55432
"$pgbin/initdb" -U postgres --auth-local=trust --auth-host=scram-sha-256 --no-sync -D "$pgdata" >/dev/null
"$pgbin/pg_ctl" -D "$pgdata" -l /dev/null -o "-k $work -p $pgport -h 127.0.0.1 -c shared_buffers=8MB" -w start
safix get alice token | (cd "$work" && exec "${pgpython:-/usr/bin/python3}" "$source_dir/rotation-service.py" "$pgport") &
issuer=$!
trap 'kill "$issuer"; "$pgbin/pg_ctl" -D "$pgdata" -m immediate stop; cleanup' EXIT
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
git commit -qam 'Make the credential due'
git init --bare -q "$work/upstream"
git remote add origin "$work/upstream"
git push -qu origin HEAD
rotate() { safix rotate --due --yes --deploy --push; }
database() {
    local state other=previous expected=yes
    local -a current=(alice token)
    if [[ -f $record && $(jq -r .phase "$record") == pending ]]; then
        current=(--pending alice token)
        other=pending
    fi
    state=$(safix get "${current[@]}" | curl -fsS --data-binary @- "http://127.0.0.1:$port/compare")
    echo "PostgreSQL accepts: $state (expected $1)"
    [[ $state == "$1" ]]
    if [[ -f $record ]]; then
        if [[ $other == pending ]]; then safix get alice token | curl -fsS --data-binary @- "http://127.0.0.1:$port/login" | grep -q yes; fi
        if [[ $1 == new || $1 == old ]]; then expected=no; fi
        [[ $(safix get --"$other" alice token | curl -fsS --data-binary @- "http://127.0.0.1:$port/login") == "$expected" ]]
    fi
}
crash() {
    local pid status=0
    printf 'Interrupt at %s\n' "$1"
    touch "$work/stop-$1"
    safix rotate --due --yes --deploy --push &
    pid=$!
    timeout 45 bash -c 'until [[ -e $1/hit-$2 ]]; do sleep .05; done' bash "$work" "$1"
    kill -KILL "$pid"
    wait "$pid" || status=$?
    [[ $status == 137 ]]
    rm "$work/stop-$1" "$work/hit-$1"
    database "$2"
}
# Advance only the unsigned fixture's confirmation age, not the runner clock.
age_confirmation() {
    jq '.confirmation.since = 1' "$record" >"$work/confirmation"
    mv "$work/confirmation" "$record"
    git commit -qam 'Advance the waiting interval'
}
