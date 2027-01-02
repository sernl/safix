#!/usr/bin/env bash
# Only on a disposable cloud guest with an empty virtio disk for the encrypted root.
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
export SAFIX_AGE_KEY_FILE=/root/operator.txt

unlock() (cd /root/repo && safix get alice unlock)

check_status() {
    safix host status --json | python3 -c '
import json, sys
boot = json.load(sys.stdin)["boot"]
assert boot["protection"] == "tpm2" and boot["identityReady"]
assert boot["imagesCurrent"] == (sys.argv[1] == "current"), boot
if sys.argv[1] != "current":
    assert sys.argv[1] in boot["staleKernels"], boot
' "$1"
}

prepare() {
    [[ -c /dev/tpmrm0 && -b /dev/vdc ]]
    [[ $(blockdev --getsize64 /dev/vdc) == 10737418240 && -z $(wipefs --noheadings /dev/vdc) ]]
    swapoff -a
    mount -t ramfs -o mode=0700 ramfs /root
    touch /root/safix-ci-guest
    plaintext=${1:-false} bash guest.sh prepare
    apt-get install -y --no-install-recommends cryptsetup-initramfs libtss2-tcti-device0t64 \
        libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64
    unlock | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --iter-time 50 --key-file - /dev/vdc
    if head -c 32 /dev/urandom | cryptsetup open --test-passphrase --key-file - /dev/vdc; then exit 1; fi
    unlock | cryptsetup open --key-file - /dev/vdc safixroot
    mkfs.ext4 -q /dev/mapper/safixroot
    local boot prefix=
    boot=$(findmnt -n -o SOURCE -T /boot)
    [[ $boot == /dev/vda* ]]
    if ! mountpoint -q /boot; then prefix=/boot; fi
    cat >/lib/cryptsetup/scripts/safix-test <<'SH'
#!/bin/sh
if [ -r /run/safix-for-initrd/unlock ]; then exec cat /run/safix-for-initrd/unlock; fi
exec /lib/cryptsetup/askpass 'Unlock safixroot: '
SH
    chmod 755 /lib/cryptsetup/scripts/safix-test
    echo 'safixroot /dev/vdc none luks,initramfs,keyscript=/lib/cryptsetup/scripts/safix-test' >/etc/crypttab
    if [[ ${1:-false} == true ]]; then
        safix host setup web --initrd-identity /root/early.txt --accept-unencrypted-identity --yes
    else
        install -d -m 0700 /etc/safix
        recipient=$(age-keygen -y /root/early.txt)
        [[ $(safix host seal-initrd /etc/safix/early.cred </root/early.txt) == "$recipient" ]]
        rm /root/early.txt
        safix host setup web --sealed-initrd-identity /etc/safix/early.cred --from /root/bundle --yes
    fi
    safix host update --from /root/bundle
    if [[ ${1:-false} != true ]]; then
        image=/boot/initrd.img-$(uname -r)
        [[ $(stat -c %a "$image") == 600 ]]
        lsinitramfs "$image" | grep -Fx 'etc/safix-initrd/identity.cred'
        if lsinitramfs "$image" | grep -Fx 'etc/safix-initrd/identity.txt'; then exit 1; fi
        check_status current
        ln -s "vmlinuz-$(uname -r)" /boot/vmlinuz-ci-old
        check_status ci-old
        cp "/boot/.safix-previous/${image##*/}" /boot/initrd.img-ci-old
        check_status ci-old
        rm /boot/{initrd.img,vmlinuz}-ci-old
        check_status current
    fi
    cat >/boot/grub/grub.cfg <<GRUB
serial --unit=0 --speed=115200
terminal_output serial
set timeout=0
menuentry 'Encrypted root' {
    echo 'safix: loading encrypted root kernel'
    linux $prefix/vmlinuz-$(uname -r) root=/dev/mapper/safixroot ro console=ttyS0
    initrd $prefix/initrd.img-$(uname -r)
    echo 'safix: starting encrypted root kernel'
}
GRUB
    mount /dev/mapper/safixroot /mnt
    cp -ax /. /mnt
    cp -a /root/. /mnt/root/
    echo '/dev/mapper/safixroot / ext4 defaults 0 1' >/mnt/etc/fstab
    if [[ -z $prefix ]]; then
        echo "$boot /boot ext4 defaults 0 2" >>/mnt/etc/fstab
    else
        echo "$boot /mnt ext4 defaults 0 2" >>/mnt/etc/fstab
        echo '/mnt/boot /boot none bind,x-systemd.requires-mounts-for=/mnt 0 0' >>/mnt/etc/fstab
    fi
    umount /mnt
    cryptsetup close safixroot
    sync
}

case $1 in
prepare) prepare "${2:-false}" ;;
verify)
    findmnt -n -o SOURCE / | grep -Fx /dev/mapper/safixroot
    cryptsetup status safixroot | grep -F /dev/vdc
    findmnt -n -o SOURCE /boot | grep -E '^/dev/vda'
    bash guest.sh verify
    ;;
*) exit 1 ;;
esac
