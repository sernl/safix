#!/usr/bin/env bash
# Only on a disposable cloud guest with two new, empty virtio disks.
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
export SAFIX_AGE_KEY_FILE=/root/operator.txt

unlock() (cd /root/repo && safix get alice unlock)

prepare() {
    [[ -c /dev/tpmrm0 && -b /dev/vdc && -b /dev/vdd ]]
    [[ $(blockdev --getsize64 /dev/vdc) == 10737418240 && $(blockdev --getsize64 /dev/vdd) == 2147483648 ]]
    for drive in /dev/vdc /dev/vdd; do
        [[ -z $(wipefs --noheadings "$drive") ]]
    done
    swapoff -a
    mount -t ramfs -o mode=0700 ramfs /root
    touch /root/safix-ci-guest
    bash guest.sh prepare
    apt-get install -y --no-install-recommends cryptsetup-initramfs fdisk
    unlock | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --iter-time 50 --key-file - /dev/vdc
    if head -c 32 /dev/urandom | cryptsetup open --test-passphrase --key-file - /dev/vdc; then exit 1; fi
    unlock | cryptsetup open --key-file - /dev/vdc safixroot
    mkfs.ext4 -q /dev/mapper/safixroot
    printf 'label: gpt\n,\n' | sfdisk /dev/vdd
    udevadm settle
    mkfs.ext4 -q -L safixboot /dev/vdd1
    mount /dev/vdd1 /mnt
    cp -ax /boot/. /mnt
    umount /mnt
    # Leave the cloud image's GRUB installation in place and point it at the new boot disk.
    cat >/boot/grub/grub.cfg <<'GRUB'
serial --unit=0 --speed=115200
terminal_output serial
echo 'safix: searching for boot disk'
insmod configfile
insmod part_gpt
insmod ext2
ls
search --no-floppy --label --set=root safixboot
echo "safix: selected $root"
set prefix=($root)/grub
configfile /grub/grub.cfg
GRUB
    mount /dev/vdd1 /boot
    cat >/lib/cryptsetup/scripts/safix-test <<'SH'
#!/bin/sh
if [ -r /run/safix-for-initrd/unlock ]; then exec cat /run/safix-for-initrd/unlock; fi
exec /lib/cryptsetup/askpass 'Unlock safixroot: '
SH
    chmod 755 /lib/cryptsetup/scripts/safix-test
    echo 'safixroot /dev/vdc none luks,initramfs,keyscript=/lib/cryptsetup/scripts/safix-test' >/etc/crypttab
    safix host setup web --initrd-identity /root/early.txt --accept-unencrypted-identity --yes
    safix host update --from /root/bundle
    cat >/boot/grub/grub.cfg <<GRUB
set timeout=0
menuentry 'Encrypted root' {
    echo 'safix: loading encrypted root kernel'
    linux /vmlinuz-$(uname -r) root=/dev/mapper/safixroot ro console=ttyS0
    initrd /initrd.img-$(uname -r)
    echo 'safix: starting encrypted root kernel'
}
GRUB
    mount /dev/mapper/safixroot /mnt
    cp -ax /. /mnt
    cp -a /root/. /mnt/root/
    printf '/dev/mapper/safixroot / ext4 defaults 0 1\nLABEL=safixboot /boot ext4 defaults 0 2\n' >/mnt/etc/fstab
    umount /mnt
    cryptsetup close safixroot
    sync
}

case $1 in
prepare) prepare ;;
verify)
    findmnt -n -o SOURCE / | grep -Fx /dev/mapper/safixroot
    cryptsetup status safixroot | grep -F /dev/vdc
    findmnt -n -o SOURCE /boot | grep -Fx /dev/vdd1
    bash guest.sh verify
    ;;
*) exit 1 ;;
esac
