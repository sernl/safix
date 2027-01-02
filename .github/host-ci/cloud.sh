#!/usr/bin/env bash

# The caller supplies a verified qcow2 image in a private work directory.
boot_cloud() {
    [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
    [[ ${SAFIX_HOST_CI:-} == disposable ]]
    ssh-keygen -q -t ed25519 -N '' -f guest
    local sudo_rule='    sudo: ALL=(ALL) NOPASSWD:ALL'
    if [[ ${1:-} == alpine ]]; then sudo_rule=''; fi
    cat >user-data <<EOF
#cloud-config
users:
  - name: tester
$sudo_rule
    ssh_authorized_keys:
      - $(cat guest.pub)
runcmd:
${cloud_setup:-}
  - touch /root/safix-ci-guest
EOF
    if [[ ${1:-} == alpine ]]; then
        seed_alpine
    fi
    qemu-img resize "${image:?}" "${disk_size:-8G}"
    cloud-localds seed.img user-data
    start_cloud
    # A reboot can lose the connection without sending a TCP close.
    options=(-F /dev/null -i "$PWD/guest" -o BatchMode=yes -o ConnectTimeout=3 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes -o "UserKnownHostsFile=$PWD/known" -o StrictHostKeyChecking=accept-new)
    ready test -e /root/safix-ci-guest
    options[-1]=StrictHostKeyChecking=yes
}

start_cloud() {
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -display none -serial file:serial.log \
        -qmp unix:monitor.sock,server=on,wait=off \
        -drive "file=$image,format=qcow2,if=virtio" -drive file=seed.img,format=raw,if=virtio \
        "${extra_drives[@]}" \
        -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
    pid=$!
    trap 'kill "$pid"' EXIT
}

remote() { ssh "${options[@]}" -p 2222 tester@127.0.0.1 sudo env SAFIX_HOST_CI="$SAFIX_HOST_CI" "$@"; }
ready() {
    for _ in {1..60}; do
        if remote "$@" 2>/dev/null; then return; fi
        sleep 2
    done
    remote true || :
    grep -Ei 'safix:|safixroot|cryptsetup:|Kernel panic|Kernel command line:|initramfs.*failed|failed to start|login:|eth0|dhcp|sshd|apk|error|warning' "${work:-.}/serial.log" | grep -Ev 'ssh-(ed25519|rsa)|keygen|PRIVATE|PUBLIC' || true
    exit 1
}
