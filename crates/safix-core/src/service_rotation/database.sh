# The header and all passwords arrive on stdin, never in the command string.
set +a
export LC_ALL=C
fail() {
    builtin printf %s "$1"
    exit 1
}
read_part() { IFS= read -r -d '' "$1"; }
for field in client operation server port database account first second administrator challenge; do
    read_part "$field"
done
password() {
    read_part "$1"
    case "${!1}" in
        '' | *[!a-zA-Z0-9_+=./@%:-]*) fail input ;;
    esac
}
password current
if [[ $first != "$second" ]]; then read_part old_login; fi
if [[ $operation != preflight ]]; then
    password candidate
    if [[ $first != "$second" ]]; then read_part new_login; fi
fi
if [[ -n $administrator ]]; then
    password authority
else
    administrator=$first
    authority=$current
fi

pg_settings() {
    builtin printf '[safix]\nhost=%s\nport=%s\ndbname=%s\nuser=%s\npassword=%s\nconnect_timeout=5\ngssencmode=disable\n' "$server" "$port" "$database" "$1" "$2"
    if [[ $server == 127.0.0.1 || $server == ::1 ]]; then
        builtin printf 'sslmode=disable\n'
    else
        builtin printf 'sslmode=verify-full\nsslrootcert=%s\n' "$ca"
    fi
}
maria_settings() {
    builtin printf '[client]\nhost=%s\nport=%s\nuser=%s\npassword=%s\nprotocol=tcp\nconnect-timeout=5\n' "$server" "$port" "$1" "$2"
    if [[ $server == 127.0.0.1 || $server == ::1 ]]; then
        builtin printf 'skip-ssl\n'
    else
        builtin printf 'ssl\nssl-verify-server-cert\nssl-ca=%s\n' "$ca"
    fi
}
if [[ $server != 127.0.0.1 && $server != ::1 ]]; then
    for ca in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt /etc/ca-certificates/extracted/tls-ca-bundle.pem; do
        if [[ -r $ca ]]; then break; fi
    done
    [[ -r $ca ]] || fail tls
fi

# A failed connection is not evidence of revocation. Only an explicit
# authentication denial counts, and only the fixed verdict leaves the shell.
query() {
    if [[ $client == postgresql ]]; then
        if reply=$(builtin printf 'SET lock_timeout=3000; SET statement_timeout=8000;\n%s\n' "$3" | PGSERVICE=safix PGSERVICEFILE=/dev/fd/9 psql -X -w -qAt -v ON_ERROR_STOP=1 9< <(pg_settings "$1" "$2") 2>&1); then return 0; fi
    else
        if reply=$(builtin printf 'SET SESSION lock_wait_timeout=3, innodb_lock_wait_timeout=3, max_statement_time=8;\n%s\n' "$3" | mariadb --defaults-file=/dev/fd/9 --batch --raw --skip-column-names --skip-reconnect 9< <(maria_settings "$1" "$2") 2>&1); then return 0; fi
    fi
    case "$reply" in
        *'FATAL:  password authentication failed for user '* | *'ERROR 1045 (28000)'*) return 1 ;;
        *'lock timeout'* | *'statement timeout'* | *'ERROR 1205 '* | *'ERROR 1969 '*) fail timeout ;;
        *'certificate'* | *'ERROR 2026 '*) fail tls ;;
        *'permission denied'* | *'ERROR 1227 '* | *'ERROR 1044 '* | *'ERROR 1142 '*) fail permission ;;
        *) fail unknown ;;
    esac
}
login() {
    if [[ $client == postgresql ]]; then
        query "$1" "$2" 'SELECT current_user;' || return 1
        [[ $reply == "$1" ]] || fail password
    else
        query "$1" "$2" 'SELECT CURRENT_USER();' || return 1
        [[ $reply == "$1@$account" ]] || fail password
    fi
}
plugin() {
    local expected
    if [[ $administrator == "$1" ]]; then
        query "$administrator" "$authority" 'SHOW CREATE USER CURRENT_USER();' || fail password
        expected="CREATE USER \`${1}\`@\`${account}\` IDENTIFIED BY PASSWORD '*"
        [[ $reply == "$expected"* && $reply != *' OR '* ]] || fail plugin
    else
        query "$administrator" "$authority" "SELECT JSON_VALUE(Priv,'$.plugin'), COALESCE(JSON_LENGTH(JSON_QUERY(Priv,'$.auth_or')),0) FROM mysql.global_priv WHERE User='$1' AND Host='$account';" || fail password
        [[ $reply == $'mysql_native_password\t0' ]] || fail plugin
    fi
}
# Require an explicit denial, including on recovery when preflight is skipped.
if [[ $first != "$administrator" ]]; then
    if login "$administrator" "$challenge"; then fail unchecked; fi
    if [[ $client == mariadb ]]; then
        plugin "$first"
        if [[ $first != "$second" ]]; then plugin "$second"; fi
    fi
fi
if login "$first" "$challenge"; then fail unchecked; fi
if [[ $first != "$second" ]] && login "$second" "$challenge"; then fail unchecked; fi
if [[ $operation == preflight ]]; then
    login "$first" "$current" || fail password
    if [[ $client == mariadb && $first == "$administrator" ]]; then plugin "$first"; fi
    if [[ $client == postgresql && $administrator != "$first" ]]; then
        query "$administrator" "$authority" 'SELECT 1;' || fail password
    fi
    exit 0
fi
if [[ $operation == verify ]]; then
    accepted=
    if login "$first" "$current"; then accepted=old; fi
    if login "$second" "$candidate"; then
        if [[ $client == mariadb && $administrator == "$first" ]]; then
            authority=$candidate
            plugin "$second"
        fi
        if [[ -n $accepted ]]; then accepted=both; else accepted=new; fi
    fi
    [[ -n $accepted ]] || fail password
    builtin printf %s "$accepted"
    exit 0
fi
if [[ $operation == retire ]]; then
    target=$first
    if [[ $client == postgresql ]]; then
        query "$administrator" "$authority" "ALTER ROLE \"$target\" PASSWORD NULL;" || fail password
        exit 0
    fi
    candidate=$(openssl rand -hex 32)
else
    target=$second
fi
if [[ $client == postgresql ]]; then
    # psql computes the server-selected verifier locally. Its two prompts
    # read stdin because the confinement denies access to a controlling tty.
    statement=$(builtin printf '\\password %s\n%s\n%s' "$target" "$candidate" "$candidate")
    query "$administrator" "$authority" "$statement" || fail password
else
    plugin "$target"
    hash=$(builtin printf %s "$candidate" | openssl dgst -sha1 -binary | openssl dgst -sha1 -binary | od -An -v -tx1 | tr -d ' \n' | tr a-f A-F)
    [[ ${#hash} == 40 ]] || fail unknown
    who=
    if [[ $administrator != "$target" ]]; then who=" FOR '$target'@'$account'"; fi
    # SET PASSWORD never chooses or replaces an authentication plugin.
    query "$administrator" "$authority" "SET PASSWORD$who = '*$hash';" || fail password
    if [[ $administrator == "$target" ]]; then authority=$candidate; fi
    plugin "$target"
fi
