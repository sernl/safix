#!/usr/bin/env bash

# The caller supplies a verified qcow2 image in a private work directory.
boot_cloud() {
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
    [[ ${SAFIX_HOST_CI:-} == disposable ]]
    qemu-img resize "${image:?}" "${disk_size:-8G}"
    ssh-keygen -q -t ed25519 -N '' -f guest
    cat >user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat guest.pub)
runcmd:
${cloud_setup:-}
  - touch /root/safix-ci-guest
EOF
    cloud-localds seed.img user-data
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -display none -serial file:serial.log \
        -drive "file=$image,format=qcow2,if=virtio" -drive file=seed.img,format=raw,if=virtio \
        -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
    pid=$!
    trap 'kill "$pid"' EXIT
    options=(-F /dev/null -i guest -o BatchMode=yes -o ConnectTimeout=3 -o IdentitiesOnly=yes -o UserKnownHostsFile=known -o StrictHostKeyChecking=accept-new)
    ready test -e /root/safix-ci-guest
}

remote() { ssh "${options[@]}" -p 2222 tester@127.0.0.1 sudo env SAFIX_HOST_CI="$SAFIX_HOST_CI" "$@"; }
ready() {
    for _ in {1..60}; do
        if remote "$@" 2>/dev/null; then return; fi
        sleep 2
    done
    remote true || :
    grep -Ei 'safix:|Kernel panic|initramfs.*failed|cloud-init.*(error|warning|failed)|failed to start|login:' serial.log || true
    exit 1
}
