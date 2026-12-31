#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
work=$(mktemp -d)
cp .github/host-ci/guest.sh /usr/local/bin/{safix,sops} "$work/"
cd "$work"
base=https://cloud.debian.org/images/cloud/trixie/latest
image=debian-13-genericcloud-amd64.qcow2
curl -fsSLO "$base/$image"
curl -fsSL "$base/SHA512SUMS" | grep -F "  $image" | sha512sum -c -
qemu-img resize "$image" 8G
ssh-keygen -q -t ed25519 -N '' -f guest
cat >user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat guest.pub)
runcmd:
  - touch /root/safix-ci-guest
EOF
cloud-localds seed.img user-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -display none -serial file:serial.log \
    -drive "file=$image,format=qcow2,if=virtio" -drive file=seed.img,format=raw,if=virtio \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
pid=$!
trap 'kill "$pid"' EXIT
options=(-F /dev/null -i guest -o BatchMode=yes -o ConnectTimeout=3 -o IdentitiesOnly=yes -o UserKnownHostsFile=known -o StrictHostKeyChecking=accept-new)
remote() { ssh "${options[@]}" -p 2222 tester@127.0.0.1 sudo env SAFIX_HOST_CI="$SAFIX_HOST_CI" "$@"; }
ready() {
    for _ in {1..60}; do
        if remote "$@" 2>/dev/null; then return; fi
        sleep 2
    done
    grep -E 'safix:|Kernel panic|initramfs.*failed' serial.log || true
    exit 1
}
ready test -e /root/safix-ci-guest
scp "${options[@]}" -P 2222 guest.sh safix sops tester@127.0.0.1:
remote install safix sops /usr/local/bin/
remote bash guest.sh prepare
for builder in initramfs dracut; do
    remote bash guest.sh "$builder"
    remote systemctl reboot --no-block
    ready bash guest.sh booted
    remote bash guest.sh verify
    for mode in missing identity damaged clean; do
        remote bash guest.sh rebuild "$builder" "$mode"
        remote systemctl reboot --no-block
        ready bash guest.sh booted
        remote bash guest.sh verify "$mode"
    done
    remote bash guest.sh remove
done
