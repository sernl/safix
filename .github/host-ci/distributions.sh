#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
images=(debian:stable ubuntu:24.04 fedora:latest alpine:latest)
if [[ $(uname -m) == x86_64 ]]; then images+=(archlinux:latest); fi
for image in "${images[@]}"; do
    echo "::group::$image"
    docker run --rm -i --mount "type=bind,src=$(realpath "$1"),dst=/usr/local/bin/safix,readonly" "$image" sh -eu <<'SH'
case "$(. /etc/os-release; echo "$ID")" in
    alpine) apk add --no-cache git age openrc ;;
    arch) pacman -Syu --noconfirm git age ;;
    fedora) dnf -y install git-core age ;;
    *) apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git age ;;
esac
if command -v nix; then exit 1; fi
work=$(mktemp -d)
export SAFIX_AGE_KEY_FILE=$work/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE"
age-keygen -o "$work/host.txt"
mkdir "$work/repo"
cd "$work/repo"
git init -q
git config user.name test
git config user.email test@example.invalid
cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$(age-keygen -y "$work/host.txt")"
identity.key_file = "$work/host.txt"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"], format = "age" }
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
dd if=/dev/urandom bs=24 count=1 2>/dev/null | base64 | safix set alice token
safix bundle web --output "$work/offline"
test -s "$work/offline/manifest.json"
if test -e /sbin/openrc-run; then
    safix host setup web --from "$work/offline" --yes
    test -x /etc/init.d/safix
    test -L /etc/runlevels/boot/safix
    safix host remove --yes
    test ! -e /etc/init.d/safix
fi
SH
    echo '::endgroup::'
done
