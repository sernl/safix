#!/usr/bin/env bash
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if command -v nix; then exit 1; fi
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
else
    dnf -y install git-core age bubblewrap openssl postgresql postgresql-server mariadb mariadb-server
fi
readlink -f "$(command -v psql)"
readlink -f "$(command -v mariadb)"
[[ $(head -c4 "$(command -v mariadb)") == $'\177ELF' ]]
action=normal
if grep -q '^ID=ubuntu$' /etc/os-release; then
    test "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)" = 1
    if su - tester -c '/usr/bin/bwrap --unshare-user --ro-bind / / -- /usr/bin/true'; then
        echo 'Distribution permits user namespaces for bwrap'
    else
        action=ubuntu
    fi
fi
su - tester -c "PATH=$PATH:/usr/sbin bash service-rotation.sh /dev/shm $action"
if [[ $action == ubuntu ]]; then
    test "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)" = 1
fi
