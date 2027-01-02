#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/cloud.sh
source .github/host-ci/sign.sh
source .github/host-ci/fetch.sh
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
source_dir=$PWD/.github/host-ci
work=$(mktemp -d)
cp .github/host-ci/distro-guest.sh /usr/local/bin/{safix,sops} "$work/"
if [[ ${2:-} == databases ]]; then
    cp .github/host-ci/database-guest.sh modules/flake/checks/service-rotation.sh "$work/"
    awk '/<!-- begin:bwrap-profile -->/ {copy=1; next} /<!-- end:bwrap-profile -->/ {exit} copy && !/^```/ {print}' docs/guides/generators.md >"$work/bwrap-profile.sh"
    test -s "$work/bwrap-profile.sh"
elif [[ $1 == alpine ]]; then
    cp .github/host-ci/{openrc-rotation,rotation-pair}.sh "$work/"
fi
fedora_boot=false
if [[ $1 == fedora && ${2:-} == dracut ]]; then fedora_boot=true; fi
if [[ ${2:-} != databases && ${2:-} != rotation && ($1 == debian || $1 == noble || $1 == resolute || $fedora_boot == true) ]]; then
    sudo swapoff -a
    cp .github/host-ci/{guest,luks,recover}.sh "$work/"
    tpm=$(nix build --impure --no-link --print-out-paths --expr \
        '(builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.x86_64-linux.swtpm' | grep -v -- '-man$')
    state=$(mktemp -d /dev/shm/safix-tpm.XXXXXX)
    "$tpm/bin/swtpm" socket --tpm2 --tpmstate "dir=$state" --ctrl "type=unixio,path=$state/sock" --daemon --terminate
    qemu-img create -f qcow2 "$work/root.qcow2" 10G
    extra_drives=(
        -drive file=root.qcow2,format=qcow2,if=virtio
        -chardev "socket,id=ctpm,path=$state/sock"
        -tpmdev emulator,id=tpm0,chardev=ctpm
        -device tpm-tis,tpmdev=tpm0
    )
fi
if [[ $1 != alpine && ${2:-} != databases && ${2:-} != rotation && $fedora_boot == false ]]; then
    if [[ $1 == debian ]]; then bash .github/host-ci/released.sh "$work"; fi
    nix build -L --out-link "$work/previous" .#safix-upgrade-fixture
    nix build -L --out-link "$work/current" .#safix-release-packages
    cp .github/host-ci/package-guest.sh "$work/"
fi
cd "$work"
export disk_size=12G

# Alpine detects its local NoCloud seed before it detects a virtio seed disk.
# Work on the checked image without mounting a guest filesystem on the runner.
seed_alpine() {
    local start size
    qemu-img convert -f qcow2 -O raw "$image" alpine.raw
    read -r start size < <(sfdisk --json alpine.raw | jq -r '.partitiontable.partitions[] | select(.name == "/") | "\(.start) \(.size)"')
    dd if=alpine.raw of=fs.img iflag=skip_bytes,count_bytes skip=$((start * 512)) count=$((size * 512)) bs=4M status=none
    printf 'instance-id: alpine-ci\nlocal-hostname: alpine-ci\n' >meta-data
    debugfs -w -f - fs.img <<'EOF'
mkdir /var/lib/cloud
mkdir /var/lib/cloud/seed
mkdir /var/lib/cloud/seed/nocloud
write user-data /var/lib/cloud/seed/nocloud/user-data
write meta-data /var/lib/cloud/seed/nocloud/meta-data
write network-config /var/lib/cloud/seed/nocloud/network-config
EOF
    dd if=fs.img of=alpine.raw oflag=seek_bytes seek=$((start * 512)) bs=4M conv=notrunc status=none
    image=seeded.qcow2
    qemu-img convert -f raw -O qcow2 alpine.raw "$image"
}

step() { remote bash distro-guest.sh "$@"; }
reboot_guest() {
    local before
    before=$(remote cat /proc/sys/kernel/random/boot_id)
    # sshd may stop before returning the reboot command's exit status.
    step reboot || [[ $? == 255 ]]
    ready bash distro-guest.sh booted "$before"
}

case $1 in
debian)
    base=https://cloud.debian.org/images/cloud/trixie/latest
    image=debian-13-genericcloud-amd64.qcow2
    curl -fsSLO "$base/$image"
    curl -fsSL "$base/SHA512SUMS" | grep -F "  $image" | sha512sum -c -
    ;;
noble | resolute)
    base="https://cloud-images.ubuntu.com/$1/current"
    image="$1-server-cloudimg-amd64.img"
    curl -fsSLO "$base/$image"
    curl -fsSL "$base/SHA256SUMS" | grep -F "*$image" | sha256sum -c -
    ;;
fedora)
    consumer=nginx.service
    image=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
    curl --retry 3 -fsSLO "https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/$image"
    echo "50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0  $image" | sha256sum -c -
    ;;
alpine)
    consumer=consumer
    image=alpine-3.25.1-x86_64-cloudinit-r0.qcow2
    curl --retry 3 -fsSLO "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/cloud/$image"
    echo "4d63904efaf98fa2ac46b15a5ba5260e961e8638c328705ff410aa7246211d4c68c91b736d2a442b562cf3521ea7428b107a08d97b7de60db2610db8fd5bf641  $image" | sha512sum -c -
    export cloud_setup='  - apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/community sudo bash age util-linux openssh-sftp-server curl ca-certificates
  - echo "tester ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/tester
  - echo "tester:*" | chpasswd -e
  - rc-service sshd restart'
    printf 'version: 1\nconfig:\n  - type: physical\n    name: eth0\n    subnets:\n      - type: dhcp4\n' >network-config
    ;;
*) exit 2 ;;
esac
boot_cloud "$1"
scp "${options[@]}" -P 2222 distro-guest.sh safix sops tester@127.0.0.1:
if [[ ${2:-} == databases ]]; then
    scp "${options[@]}" -P 2222 database-guest.sh service-rotation.sh bwrap-profile.sh tester@127.0.0.1:
    remote bash database-guest.sh
    exit 0
fi
if [[ $1 != alpine && ${2:-} != rotation && $fedora_boot == false ]]; then
    scp "${options[@]}" -P 2222 -r package-guest.sh previous current tester@127.0.0.1:
    remote bash package-guest.sh
fi
printf 'Host web\n HostName 127.0.0.1\n User tester\n Port 2222\n IdentityFile %s/guest\n UserKnownHostsFile %s/known\n IdentitiesOnly yes\n' "$work" "$work" >config
printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/config" "$@"\n' "$work" >ssh
chmod 700 ssh
if [[ ${2:-} == rotation ]]; then
    sudo apt-get install -y bubblewrap postgresql python3-psycopg2
    if [[ $1 == debian || $1 == noble ]]; then
        remote apt-get update -q
        remote apt-get install -y age git jq bubblewrap dbus-user-session
    elif [[ $1 == alpine ]]; then
        remote install -d /usr/local/bin
    else
        remote dnf -y install age git jq bubblewrap openssh-clients
        remote getenforce | grep -x Enforcing
    fi
    remote install safix sops /usr/local/bin/
    export PATH=$work:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
    source "$source_dir/rotation-machine.sh" "$1"
    exit 0
fi
case $1 in
alpine)
    remote install safix sops /usr/local/bin/
    scp "${options[@]}" -P 2222 rotation-pair.sh tester@127.0.0.1:/tmp/
    remote sh -s <openrc-rotation.sh
    ;;
fedora)
    if [[ $fedora_boot == false ]]; then remote dnf -y install age openssh-clients; fi
    ;;
debian)
    remote apt-get install -y curl ca-certificates jq
    remote install safix /usr/local/bin/
    scp "${options[@]}" -P 2222 released tester@127.0.0.1:
    remote install -D -m 755 released /opt/released/safix
    remote /opt/released/safix --version | grep -Fx 'safix 0.10.1'
    ;;
esac
if [[ $1 == debian || ($1 == fedora && $fedora_boot == false) || $1 == alpine ]]; then
    fetch_test "$1"
fi
if [[ -f recover.sh ]]; then
    sudo systemd-creds encrypt --with-key=null --name=safix-initrd - - </dev/null >null.cred
    scp "${options[@]}" -P 2222 guest.sh luks.sh null.cred tester@127.0.0.1:
    remote install safix sops /usr/local/bin/
    source ./recover.sh
    dist=$1 encrypted_root "${2:-false}"
    exit 0
fi
step prepare
export SAFIX_AGE_KEY_FILE="$work/operator.txt"
kind=()
if age-keygen --help 2>&1 | grep -q -- '-pq'; then kind=(-pq=false); fi
age-keygen "${kind[@]}" -o "$SAFIX_AGE_KEY_FILE"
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
SESSION = { held_by = "alice", shared_with = ["web"], format = "age", restart_units = ["$consumer"] }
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
reboot_guest
step verify
verify
sign_installation --machine web
safix bundle web --output ../signed
scp "${options[@]}" -P 2222 -r ../signed tester@127.0.0.1:
remote safix host trust --from signed --trusted-roster "$roster"
PATH="$work:$PATH" safix deploy web --to web
verify
reboot_guest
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
reboot_guest
step removed
