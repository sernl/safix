#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/cloud.sh
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
work=$(mktemp -d)
cp .github/host-ci/distro-guest.sh /usr/local/bin/{safix,sops} "$work/"
cd "$work"
export disk_size=12G
case $1 in
    fedora)
        image=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
        curl --retry 3 -fsSLO "https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/$image"
        echo "50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0  $image" | sha256sum -c -
        ;;
    alpine)
        image=alpine-3.25.1-x86_64-cloudinit-r0.qcow2
        curl --retry 3 -fsSLO "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/cloud/$image"
        echo "4d63904efaf98fa2ac46b15a5ba5260e961e8638c328705ff410aa7246211d4c68c91b736d2a442b562cf3521ea7428b107a08d97b7de60db2610db8fd5bf641  $image" | sha512sum -c -
        export cloud_setup='  - apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/community sudo bash age util-linux openssh-sftp-server
  - echo "tester ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/tester
  - rc-service sshd start'
        printf 'version: 1\nconfig:\n  - type: physical\n    name: eth0\n    subnets:\n      - type: dhcp4\n' >network-config
        ;;
    *) exit 2 ;;
esac
boot_cloud
scp "${options[@]}" -P 2222 distro-guest.sh safix sops tester@127.0.0.1:
step() { remote bash distro-guest.sh "$@"; }
step prepare
printf 'Host web\n HostName 127.0.0.1\n User tester\n Port 2222\n IdentityFile %s/guest\n UserKnownHostsFile %s/known\n IdentitiesOnly yes\n' "$work" "$work" >config
printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/config" "$@"\n' "$work" >ssh
chmod 700 ssh
export SAFIX_AGE_KEY_FILE="$work/operator.txt"
age-keygen -o "$SAFIX_AGE_KEY_FILE"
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
[users.early]
recipient = "$(remote age-keygen -y /root/early.txt)"
[machines.web]
recipient = "$(remote age-keygen -y /root/web.txt)"
identity.key_file = "/root/web.txt"
installer.accept_unencrypted_identity = true
[profiles.default]
SESSION = { held_by = "alice", shared_with = ["web"], format = "age" }
EOF
if [[ $1 == fedora ]]; then
    echo 'UNLOCK = { held_by = "alice", shared_with = ["web", "early"], needed_for = "initrd", format = "age" }' >>safix.toml
fi
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
mint() { head -c 24 /dev/urandom | base64 | safix set alice "$1"; }
verify() { safix get alice session | remote cmp -s - /run/safix/session; }
mint session
if [[ $1 == fedora ]]; then mint unlock; fi
PATH="$work:$PATH" safix deploy web --to web
verify
step deployed
step reboot
ready bash distro-guest.sh booted
step verify
verify
previous=$(safix get alice session | sha256sum)
mint session
safix bundle web --output ../new
scp "${options[@]}" -P 2222 -r ../new tester@127.0.0.1:
step update
verify
[[ $(safix get alice session | sha256sum) != "$previous" ]]
step rollback
[[ $(remote sha256sum /run/safix/session | cut -d' ' -f1) == "${previous%% *}" ]]
step remove
step reboot
ready bash distro-guest.sh booted
step removed
