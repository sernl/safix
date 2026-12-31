#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/cloud.sh
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
work=$(mktemp -d)
cp .github/host-ci/guest.sh /usr/local/bin/{safix,sops} "$work/"
cd "$work"
base=https://cloud.debian.org/images/cloud/trixie/latest
image=debian-13-genericcloud-amd64.qcow2
curl -fsSLO "$base/$image"
curl -fsSL "$base/SHA512SUMS" | grep -F "  $image" | sha512sum -c -
boot_cloud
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
