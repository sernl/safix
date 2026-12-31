#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable && $(uname -m) == x86_64 ]]
# shellcheck source=.github/host-ci/cloud.sh
source .github/host-ci/cloud.sh
sudo swapoff --all
[[ -z $(swapon --show --noheadings) && $(findmnt -n -o FSTYPE -M /dev/shm) == tmpfs ]]
sudo apt-get update -q
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils acl
sudo setfacl -m "u:$(id -u):rw" /dev/kvm

# Only ciphertext and public derivations enter the flake sent to the builder.
repo=$PWD
work=$(mktemp -d)
ram=$(mktemp -d /dev/shm/safix-boot.XXXXXXXX)
cp modules/flake/checks/system-manager/{flake.nix,guest.sh} "$work/"
cd "$work"
mkdir repo
git -C "$repo" archive HEAD | tar -x -C repo
printf x86_64-linux >system
age-keygen -o "$ram/key"
recipient=$(age-keygen -y "$ram/key")
for name in token early; do
    head -c 48 /dev/urandom | base64 | tee -a "$ram/patterns" | age -r "$recipient" >"$name.age"
    age -d -i "$ram/key" "$name.age" | sha256sum | cut -d' ' -f1 >"$name.digest"
done
[[ $(sort -u "$ram/patterns" | wc -l) == 2 ]]
nix flake lock
installed=$(nix build --no-link --print-out-paths .#systemConfigs.installed)
removed=$(nix build --no-link --print-out-paths .#systemConfigs.removed)

base=https://cloud-images.ubuntu.com/noble/current
image=noble-server-cloudimg-amd64.img
curl -fsSLO "$base/$image"
curl -fsSL "$base/SHA256SUMS" | grep -F " *$image" | sha256sum -c -
boot_cloud

# Transfer the Nix installation and both profiles with their store registrations.
# The guest can switch without downloading dependencies or holding a build token.
nix=$(dirname "$(dirname "$(readlink -f "$(command -v nix-store)")")")
nix-store --query --requisites "$nix" "$installed" "$removed" >closure
tar -cf - -T closure | remote tar --no-same-owner -xf - -C /
xargs nix-store --dump-db <closure | remote "$nix/bin/nix-store" --load-db
remote install -m 0600 /dev/stdin /root/safix-test-key <"$ram/key"
scp "${options[@]}" -P 2222 guest.sh token.digest early.digest tester@127.0.0.1:
remote bash guest.sh prepare "$nix" "$installed" "$removed"

for phase in installed removed wrong; do
    echo "Ubuntu: rebooting into $phase"
    if [[ $phase == wrong ]]; then
        age-keygen | remote install -m 0600 /dev/stdin /root/safix-test-key
    fi
    remote bash guest.sh reboot "$phase"
    # The observer only orders itself after the units: it must not start them.
    # Do not even try SSH until its result appears on the serial console.
    if ! timeout 180 grep -aqF "safix observer: $phase" < <(tail -n +1 -f --pid="$pid" serial.log); then
        grep -aE 'safix|Kernel panic|ordering cycle' serial.log || true
        exit 1
    fi
    ready systemctl is-active multi-user.target
    remote bash guest.sh verify "$phase"
done
remote systemctl poweroff --no-block
wait "$pid"
trap - EXIT

# Scan the complete logical disk, including free space, and stale qcow2 clusters.
qemu-img convert -f qcow2 -O raw "$image" guest.raw
for disk in guest.raw "$image"; do
    rc=0
    LC_ALL=C grep -Fqf "$ram/patterns" "$disk" || rc=$?
    [[ $rc == 1 ]] || {
        echo "Failed plaintext exclusion on $disk" >&2
        exit 1
    }
done
rm -r -- "$ram"
echo 'Neither known plaintext appears on the powered-off Ubuntu disk.'
