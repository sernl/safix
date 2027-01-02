#!/usr/bin/env bash
# Sourced inside one disposable operator/receiver pair.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
admin() {
    if [[ $client == postgresql ]]; then
        psql -X -w -q -v ON_ERROR_STOP=1 -U alice -d postgres -p "$port" -h "$data"
    else
        mariadb --no-defaults --socket="$data/sql.sock" --user="$(id -un)"
    fi
}
start() {
    data=$(mktemp -d "${runtime:-/dev/shm}/db.XXXXXX")
    if [[ $client == postgresql ]]; then
        port=15432
        initdb -D "$data/db" -U alice --auth-local=trust --auth-host=scram-sha-256 --no-locale >/dev/null
        postgres -D "$data/db" -k "$data" -h 127.0.0.1 -p "$port" &
    else
        port=13306
        mariadb-install-db --no-defaults --skip-test-db --auth-root-socket-user="$(id -un)" --datadir="$data/db" >/dev/null
        mariadbd --no-defaults --skip-name-resolve --skip-log-bin --port="$port" --bind-address=127.0.0.1 \
            --datadir="$data/db" --socket="$data/sql.sock" --pid-file="$data/sql.pid" &
    fi
    server=$!
    for _ in {1..100}; do
        if admin </dev/null 2>/dev/null; then break; fi
        sleep 0.1
    done
    if [[ $client == postgresql ]]; then
        admin <<'SQL'
CREATE ROLE carol LOGIN CREATEROLE PASSWORD 'authority';
CREATE ROLE blue LOGIN PASSWORD 'initial';
CREATE ROLE green LOGIN PASSWORD 'inactive';
CREATE ROLE solo LOGIN PASSWORD 'single';
GRANT blue,green TO carol WITH ADMIN OPTION;
SQL
    else
        admin <<'SQL'
CREATE USER 'carol'@'127.0.%' IDENTIFIED BY 'authority';
CREATE USER 'blue'@'127.0.%' IDENTIFIED BY 'initial';
CREATE USER 'green'@'127.0.%' IDENTIFIED BY 'inactive';
CREATE USER 'solo'@'127.0.%' IDENTIFIED BY 'single';
GRANT SELECT ON mysql.global_priv TO 'carol'@'127.0.%';
GRANT UPDATE ON mysql.* TO 'carol'@'127.0.%';
SQL
    fi
}
stop() {
    if [[ -n ${server:-} ]]; then
        kill "$server"
        wait "$server" || true
        server=
    fi
}
# Always open a fresh connection. An outage cannot stand in for denial.
probe() {
    local login=$1 expected=$2 reply
    if [[ $client == postgresql ]]; then
        if reply=$(PGSERVICE=test PGSERVICEFILE=/dev/fd/9 psql -X -w -qAt -c 'SELECT current_user' 9< <(
            printf '[test]\nhost=127.0.0.1\nport=%s\ndbname=postgres\nuser=%s\npassword=' "$port" "$login"
            cat
            printf '\n'
        ) 2>&1); then
            [[ $expected == allow && $reply == "$login" ]]
        else
            [[ $expected == deny && $reply == *'password authentication failed'* ]]
        fi
    else
        if reply=$(mariadb --defaults-file=/dev/fd/9 --batch --skip-column-names -e 'SELECT CURRENT_USER()' 9< <(
            printf '[client]\nhost=127.0.0.1\nprotocol=tcp\nport=%s\nuser=%s\npassword=' "$port" "$login"
            cat
            printf '\n'
        ) 2>&1); then
            [[ $expected == allow && $reply == "$login@127.0.%" ]]
        else
            [[ $expected == deny && $reply == *'ERROR 1045 '* ]]
        fi
    fi
}
