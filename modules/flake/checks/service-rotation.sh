#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $(id -u) != 0 ]]
setup=
if [[ ${2:-} == ubuntu ]]; then setup=$PWD/bwrap-profile.sh; fi
work=$(mktemp -d "$1/safix.XXXXXXXX")
export HOME=$work SAFIX_AGE_KEY_FILE=$work/identity
server=
stop() {
    if [[ -n $server ]]; then
        kill "$server" || true
        wait "$server" || true
        server=
    fi
}
trap 'stop; rm -rf "$work"' EXIT
cd "$work"
maria_dir=${3:-$work}
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
if [[ -n ${SAFIX_TEST_OD:-} ]]; then
    for path in "$SAFIX_TEST_HOME" "$SAFIX_TEST_CONFIG" "$SAFIX_AGE_KEY_FILE"; do [[ -r $path ]]; done
    cat >"$SAFIX_TEST_OD" <<CHECK
#!/bin/bash
for path in '$SAFIX_TEST_HOME' '$SAFIX_TEST_CONFIG' '$SAFIX_AGE_KEY_FILE'; do
    if { : <"\$path"; } 2>/dev/null; then exit 99; fi
done
exec /usr/bin/od "\$@"
CHECK
    chmod +x "$SAFIX_TEST_OD"
    if "$SAFIX_TEST_OD" </dev/null; then exit 1; fi
fi
admin() {
    if [[ $client == postgresql ]]; then
        psql -X -q -v ON_ERROR_STOP=1 -h "$work" -p "$port" -U alice -d postgres
    else
        mariadb --no-defaults --socket="$maria_dir/sql.sock" --user="$(id -un)"
    fi
}
start() {
    if [[ $client == postgresql ]]; then
        port=15432
        initdb -D db --auth-local=trust --auth-host=scram-sha-256 --no-locale -U alice >/dev/null
        postgres -D db -h 127.0.0.1 -p "$port" -k "$work" &
    else
        port=13306
        mariadb-install-db --no-defaults --skip-test-db --auth-root-socket-user="$(id -un)" --datadir="$maria_dir/maria" >/dev/null
        mariadbd --no-defaults --skip-name-resolve --skip-log-bin --port="$port" --bind-address=127.0.0.1 \
            --datadir="$maria_dir/maria" --socket="$maria_dir/sql.sock" --pid-file="$maria_dir/sql.pid" &
    fi
    server=$!
    for _ in {1..100}; do
        if admin </dev/null 2>/dev/null; then return; fi
        sleep 0.1
    done
    echo "$client startup failed" >&2
    exit 1
}
seed() {
    if [[ $client == postgresql ]]; then
        admin <<'SQL'
DROP ROLE IF EXISTS carol,blue,green;
CREATE ROLE carol LOGIN CREATEROLE PASSWORD 'authority';
CREATE ROLE blue LOGIN PASSWORD 'initial';
CREATE ROLE green LOGIN PASSWORD 'inactive';
GRANT blue,green TO carol WITH ADMIN OPTION;
SQL
    else
        admin <<'SQL'
CREATE OR REPLACE USER 'carol'@'127.0.%' IDENTIFIED BY 'authority';
CREATE OR REPLACE USER 'blue'@'127.0.%' IDENTIFIED BY 'initial';
CREATE OR REPLACE USER 'green'@'127.0.%' IDENTIFIED BY 'inactive';
GRANT SELECT ON mysql.global_priv TO 'carol'@'127.0.%';
GRANT UPDATE ON mysql.* TO 'carol'@'127.0.%';
SQL
    fi
}
commit() {
    git add -A
    git commit --allow-empty -qm fixture
}
rotate() (
    mkdir "$client-$1"
    cd "$client-$1"
    git init -q
    git config user.name alice
    git config user.email alice@example.invalid
    cat >safix.toml <<EOF
[project]
name = "database"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[profiles.default]
TOKEN = { held_by = "alice", format = "age" }
EOF
    if [[ $1 == pair ]]; then
        cat >>safix.toml <<'EOF'
LOGIN = { held_by = "alice", format = "age" }
ADMIN = { held_by = "alice", format = "age" }
EOF
    fi
    commit
    safix fix --yes
    commit
    printf initial | safix set alice token
    if [[ $1 == pair ]]; then
        printf blue | safix set alice login
        printf authority | safix set alice admin
    fi
    safix fix --yes
    commit
    grep -v '^TOKEN =' safix.toml >declaration
    mv declaration safix.toml
    cat >>safix.toml <<'EOF'
[profiles.default.TOKEN]
held_by = "alice"
format = "age"
type = "hex"
EOF
    if [[ $1 == pair ]]; then
        echo '[profiles.default.TOKEN.generate.files.LOGIN]' >>safix.toml
        echo 'output = "login"' >>safix.toml
    fi
    {
        echo '[profiles.default.TOKEN.generate.service]'
        echo "type = \"$client\""
        if [[ $1 == pair ]]; then echo 'uses = ["ADMIN"]'; fi
        echo '[profiles.default.TOKEN.generate.service.database]'
        echo 'host = "127.0.0.1"'
        echo "port = $port"
        if [[ $client == mariadb ]]; then echo 'account = "127.0.%"'; fi
        if [[ $1 == pair ]]; then
            echo 'administrator = "carol"'
            echo 'logins = ["blue", "green"]'
        else
            echo 'logins = ["blue"]'
        fi
    } >>safix.toml
    commit
    if [[ $mode == refuse || $mode == missing ]]; then
        before=$(git rev-parse HEAD)
        if message=$(safix rotate alice token 2>&1); then exit 1; fi
        if [[ $mode == missing ]]; then
            [[ $message == *generator_command_unavailable* && $message == *postgresql-client* ]]
        else
            [[ $message == *sandbox_unavailable* && $message == *pivot_root* ]]
        fi
        [[ $(git rev-parse HEAD) == "$before" && -z $(git status --porcelain) ]]
        echo 'Refused before preparation in a default container'
        exit 0
    fi
    if [[ -n $setup && $client == postgresql && $mode == single ]]; then
        before=$(git rev-parse HEAD)
        if message=$(safix rotate alice token 2>&1); then exit 1; fi
        [[ $message == *sandbox_unavailable* && $message == *AppArmor* && $message == *generators.md* ]]
        [[ $(git rev-parse HEAD) == "$before" && -z $(git status --porcelain) ]]
        echo 'Refused before preparation under AppArmor'
        bash -eu "$setup"
        /usr/bin/bwrap --unshare-user --ro-bind / / -- /usr/bin/true
    fi
    for login in green blue; do
        safix rotate alice token
        if [[ $1 == pair ]]; then
            [[ $(safix get alice login) == "$login" ]]
            safix rotate --retire alice token
        fi
    done
    echo "$client $1 OK"
)
if [[ ${2:-} == refuse || ${2:-} == missing ]]; then
    client=postgresql port=5432 mode=$2
    rotate single
    exit
fi
for client in postgresql mariadb; do
    start
    for mode in single pair; do
        seed
        rotate "$mode"
    done
    stop
done
