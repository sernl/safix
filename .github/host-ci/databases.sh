#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
walk=$PWD/modules/flake/checks/service-rotation.sh
if [[ $(uname) == Darwin ]]; then
    if [[ ${1:-} == nix ]]; then
        disk=$(hdiutil attach -nomount ram://1048576 | tr -d '[:space:]')
        trap 'hdiutil detach "$disk"' EXIT
        diskutil eraseVolume HFS+ SafixDB "$disk"
        nix shell --inputs-from . .#safix nixpkgs#age nixpkgs#bash nixpkgs#postgresql nixpkgs#mariadb nixpkgs#openssl nixpkgs#coreutils \
            -c bash -eu -c 'for program in safix psql mariadb openssl; do [[ $(command -v "$program") == /nix/store/* ]]; done; exec bash "$1" /Volumes/SafixDB' bash "$walk"
        exit
    fi
    export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
    brew install postgresql@17 mariadb openssl@3 age
    prefix=$(brew --prefix)
    disk=$(hdiutil attach -nomount ram://1048576 | tr -d '[:space:]')
    probe=$(mktemp -d "$prefix/Cellar/safix-test.XXXXXXXX")
    config=$(mktemp "$prefix/etc/safix-test.XXXXXXXX")
    private=$(mktemp "$HOME/safix-test.XXXXXXXX")
    trap 'rm -rf "$probe"; rm -f "$config" "$private"; hdiutil detach "$disk"' EXIT
    diskutil eraseVolume HFS+ SafixDB "$disk"
    export PATH="$PWD/standalone/bin:$prefix/opt/postgresql@17/bin:$prefix/opt/openssl@3/bin:$prefix/opt/mariadb/bin:$prefix/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    file -L "$(command -v mariadb)" | grep 'Mach-O'
    mkdir -p "$probe/1/bin"
    export PATH="$probe/1/bin:$PATH" SAFIX_TEST_OD="$probe/1/bin/od" SAFIX_TEST_CONFIG="$config" SAFIX_TEST_HOME="$private"
    /bin/bash "$walk" /Volumes/SafixDB
    exit
fi
docker run --rm -i \
    --mount "type=bind,src=$(realpath standalone/bin/safix),dst=/usr/local/bin/safix,readonly" \
    --mount "type=bind,src=$walk,dst=/walk.sh,readonly" debian:stable bash -eu <<'SH'
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git age bubblewrap postgresql-client-common
useradd -m alice
su - alice -c 'bash /walk.sh /dev/shm missing'
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client
su - alice -c 'bash /walk.sh /dev/shm refuse'
SH
