#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
walk=$PWD/modules/flake/checks/service-rotation.sh
if [[ $(uname) == Darwin ]]; then
    export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
    brew install postgresql@17 mariadb openssl@3 age
    prefix=$(brew --prefix)
    disk=$(hdiutil attach -nomount ram://1048576 | tr -d ' ')
    trap 'hdiutil detach "$disk"' EXIT
    diskutil eraseVolume HFS+ SafixDB "$disk"
    export PATH="$PWD/standalone/bin:$prefix/opt/postgresql@17/bin:$prefix/opt/openssl@3/bin:$prefix/opt/mariadb/bin:$prefix/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    /bin/bash "$walk" /Volumes/SafixDB
    exit
fi
for image in debian:stable ubuntu:24.04 fedora:latest; do
    echo "::group::$image"
    docker run --rm -i --cap-add SYS_ADMIN --security-opt apparmor=unconfined --shm-size=512m \
        --mount "type=bind,src=$(realpath standalone/bin/safix),dst=/usr/local/bin/safix,readonly" \
        --mount "type=bind,src=$walk,dst=/walk.sh,readonly" "$image" bash -eu <<'SH'
if command -v nix; then exit 1; fi
if [[ -e /etc/debian_version ]]; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        git age bubblewrap openssl postgresql postgresql-client mariadb-server mariadb-client
    for name in initdb postgres; do ln -s /usr/lib/postgresql/*/bin/"$name" /usr/local/bin/"$name"; done
if [[ -e /etc/debian_version ]] && grep -q '^ID=debian$' /etc/os-release; then
    echo 'deb http://deb.debian.org/debian bookworm main' >/etc/apt/sources.list.d/older.list
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client-15
    clients=(/usr/lib/postgresql/*/bin/psql)
    [[ ${#clients[@]} -ge 2 ]]
    printf 'Distribution client: %s\n' "${clients[@]}"
fi
else
    dnf -y install git-core age bubblewrap openssl postgresql postgresql-server mariadb mariadb-server shadow-utils util-linux
fi
readlink -f "$(command -v psql)"
readlink -f "$(command -v mariadb)"
[[ $(head -c4 "$(command -v mariadb)") == $'\177ELF' ]]
useradd -m alice
su - alice -c 'bash /walk.sh /dev/shm'
SH
    echo '::endgroup::'
done
