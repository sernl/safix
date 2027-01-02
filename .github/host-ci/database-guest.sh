#!/usr/bin/env bash
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if command -v nix; then exit 1; fi
install -d -m 755 /usr/local/bin
install -m 755 safix /usr/local/bin/safix
if [[ -e /etc/debian_version ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y --no-install-recommends git age bubblewrap openssl postgresql postgresql-client mariadb-server mariadb-client
    for name in initdb postgres; do ln -s /usr/lib/postgresql/*/bin/"$name" /usr/local/bin/"$name"; done
    if grep -q '^ID=debian$' /etc/os-release; then
        echo 'deb http://deb.debian.org/debian bookworm main' >/etc/apt/sources.list.d/older.list
        apt-get update -q
        apt-get install -y --no-install-recommends postgresql-client-15
        clients=(/usr/lib/postgresql/*/bin/psql)
        [[ ${#clients[@]} -ge 2 ]]
        printf 'Distribution client: %s\n' "${clients[@]}"
    fi
elif [[ -e /etc/alpine-release ]]; then
    apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/community git bubblewrap openssl coreutils postgresql postgresql-client mariadb mariadb-client
else
    dnf -y install git-core age bubblewrap openssl postgresql postgresql-server mariadb mariadb-server
fi
readlink -f "$(command -v psql)"
readlink -f "$(command -v mariadb)"
[[ $(head -c4 "$(command -v mariadb)") == $'\177ELF' ]]
action=normal
server_dir=
if grep -q '^ID=ubuntu$' /etc/os-release; then
    test "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)" = 1
    if su - tester -c '/usr/bin/bwrap --unshare-user --ro-bind / / -- /usr/bin/true'; then
        grep -q '^VERSION_CODENAME=resolute$' /etc/os-release
        install -d -m 0755 /var/lib/mysql/safix
        server_dir=/var/lib/mysql/safix
        mount -t tmpfs -o size=512M,mode=0700,uid="$(id -u tester)" tmpfs "$server_dir"
        trap 'journalctl -k -g "apparmor=.*DENIED.*mariadbd" --no-pager | cut -c1-220' ERR
        echo 'Distribution permits user namespaces for bwrap'
    else
        grep -q '^VERSION_CODENAME=noble$' /etc/os-release
        action=ubuntu
    fi
fi
su - tester -c "PATH=$PATH:/usr/sbin bash service-rotation.sh /dev/shm $action $server_dir"
if [[ $action == ubuntu ]]; then
    test "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)" = 1
fi
