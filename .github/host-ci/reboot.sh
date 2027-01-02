#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/cloud.sh
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl dosfstools
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
work=$(mktemp -d)
cp .github/host-ci/{guest,sign}.sh /usr/local/bin/{safix,sops} "$work/"
cd "$work"
truncate -s 32M esp
mkfs.fat esp
sudo unshare --mount --propagation private bash -eu <<'SH'
mount -t vfat -o loop,umask=077 esp /boot
trap 'umount /boot' EXIT
if /usr/local/bin/safix host setup web --initrd-identity /root/unused --accept-unencrypted-identity --yes >fat-refusal 2>&1; then exit 1; fi
refusal=$(<fat-refusal)
printf '%s\n' "${refusal//│/ }" | tr -s '[:space:]' ' ' | grep -F -- '--initrd-identity requires hard links and Unix modes on /boot (found vfat)'
test ! -e /var/lib/safix/setup.json
SH
base=https://cloud.debian.org/images/cloud/trixie/latest
image=debian-13-genericcloud-amd64.qcow2
curl -fsSLO "$base/$image"
curl -fsSL "$base/SHA512SUMS" | grep -F "  $image" | sha512sum -c -
boot_cloud
scp "${options[@]}" -P 2222 guest.sh sign.sh safix sops tester@127.0.0.1:
remote install safix sops /usr/local/bin/
remote install sign.sh /root/sign.sh
remote bash guest.sh prepare
remote bash guest.sh no-tpm
for builder in initramfs dracut; do
    echo "Testing $builder"
    remote bash guest.sh "$builder"
    remote systemctl reboot --no-block
    ready bash guest.sh booted
    remote bash guest.sh verify
    remote bash guest.sh sign
    remote systemctl reboot --no-block
    ready bash guest.sh booted
    remote bash guest.sh verify
    for mode in missing identity damaged clean; do
        echo "Testing $builder: $mode"
        remote bash guest.sh rebuild "$builder" "$mode"
        remote systemctl reboot --no-block
        ready bash guest.sh booted
        remote bash guest.sh verify "$mode"
    done
    remote bash guest.sh remove
done
