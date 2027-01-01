#!/usr/bin/env bash
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/root DEBIAN_FRONTEND=noninteractive
if command -v dnf; then
    dnf -y install ./previous/*.rpm
    [[ $(safix --version) == 'safix 0.9.0' ]]
    dnf -y upgrade ./current/*.rpm
    matchpathcon -V /usr/bin/safix
else
    apt-get update
    apt-get install -y ./previous/*.deb
    [[ $(safix --version) == 'safix 0.9.0' ]]
    apt-get install -y ./current/*.deb
fi
[[ $(command -v safix) == /usr/bin/safix ]]
cmp /usr/bin/safix ./safix
[[ ! -e /var/lib/safix && ! -e /etc/systemd/system/safix.service ]]
install -Dm755 sops /usr/local/bin/sops
if command -v dnf; then exit 0; fi

work=$(mktemp -d /run/package.XXXXXX)
cd "$work"
export HOME=$work SAFIX_AGE_KEY_FILE=$work/operator.txt
safix host setup web --generate-key --yes
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
mkdir repo
cd repo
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
recipient = "$(age-keygen -y /var/lib/safix/identity.txt)"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"] }
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
head -c 24 /dev/urandom | base64 | safix set alice token
safix bundle web --output "$work/bundle"
safix host update --from "$work/bundle"
systemctl restart safix.service
systemd-run --wait --pipe -p Requires=safix.service -p After=safix.service /usr/bin/test -s /run/safix/token
safix get alice token | cmp -s - /run/safix/token
safix host remove --yes
apt-get remove -y safix
[[ ! -e /usr/bin/safix && ! -e /run/safix && ! -e /etc/systemd/system/safix.service ]]
