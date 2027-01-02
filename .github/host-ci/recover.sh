#!/usr/bin/env bash
# Sourced by boot-distro.sh after starting the disposable cloud guest.

power_off() {
    remote systemctl poweroff --no-block || [[ $? == 255 ]]
    wait "$pid"
    trap - EXIT
}

# QEMU discards writes to the disk copy. The original TPM is disconnected.
recovery_prompt() {
    local mode=$1
    local -a extra_drives=(-snapshot -drive file=root.qcow2,format=qcow2,if=virtio)
    if [[ $mode == cleared ]]; then
        mkdir "$state/cleared"
        "$tpm/bin/swtpm" socket --tpm2 --tpmstate "dir=$state/cleared" \
            --ctrl "type=unixio,path=$state/cleared/sock" --daemon --terminate
        extra_drives+=(
            -chardev "socket,id=ctpm,path=$state/cleared/sock"
            -tpmdev emulator,id=tpm0,chardev=ctpm
            -device tpm-tis,tpmdev=tpm0
        )
    fi
    : >serial.log
    start_cloud
    local prompt='Unlock safixroot:|Please unlock disk safixroot:|Please enter passphrase for disk|Please enter passphrase for.*safixroot'
    for _ in {1..90}; do
        if grep -aqE "$prompt" serial.log; then break; fi
        sleep 1
    done
    if ! grep -aqE "$prompt" serial.log; then
        echo "Did not see the $mode passphrase prompt" >&2
        grep -aoEi '(please (enter passphrase for|unlock disk)|unlock safixroot|cryptsetup: (warning|error)|kernel panic)' serial.log | tail -8 >&2 || :
        return 1
    fi
    if grep -aq 'safix: initrd installation succeeded' serial.log; then exit 1; fi
    if [[ $mode == removed ]]; then
        if grep -aq 'safix: initrd installation failed' serial.log; then exit 1; fi
    else
        # Kernel log messages can interrupt a console write on the serial port.
        grep -aoF 'safix: check the boot identity' serial.log
        grep -aoF 'use the disk recovery passphrase.' serial.log
    fi
    kill "$pid"
    wait "$pid"
    trap - EXIT
    echo "Reached the disk passphrase prompt: $mode"
}

encrypted_root() {
    local action slot
    remote bash luks.sh prepare "${1:-false}"
    if [[ ${1:-false} == fat ]]; then return; fi
    echo 'Requesting first encrypted boot'
    reboot_guest
    remote bash luks.sh verify first inspect
    if [[ ${1:-false} == true ]]; then return; fi
    for action in upgrade rotate rollback missing damaged; do
        echo "Testing $action"
        remote bash luks.sh "$action"
        echo "Requesting reboot after $action"
        reboot_guest
        slot=first
        if [[ $action == rotate ]]; then slot=rotated; fi
        remote bash luks.sh verify "$slot"
    done
    power_off
    recovery_prompt absent
    recovery_prompt cleared
    "$tpm/bin/swtpm" socket --tpm2 --tpmstate "dir=$state" --ctrl "type=unixio,path=$state/sock" --daemon --terminate
    start_cloud
    ready bash luks.sh verify first
    remote bash luks.sh reseal
    reboot_guest
    remote bash luks.sh verify rotated inspect
    if [[ $dist == noble ]]; then remote bash luks.sh remove detach; else remote bash luks.sh remove; fi
    power_off
    recovery_prompt removed
}
