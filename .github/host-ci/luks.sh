#!/usr/bin/env bash
# Only on a disposable cloud guest with an empty virtio disk for the encrypted root.
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
export SAFIX_AGE_KEY_FILE=/root/operator.txt

unlock() (cd /root/repo && safix get alice unlock)

boot_image() {
    if [[ -f /etc/fedora-release ]]; then echo "initramfs-$1.img"; else echo "initrd.img-$1"; fi
}

list_image() {
    if [[ ! -e /usr/lib/dracut/modules.d/98unlockprobe ]]; then
        lsinitramfs "$1"
    else
        lsinitrd "$1"
    fi
}

dracut_root() {
    if [[ ! -f /etc/fedora-release ]]; then
        local packages=(dracut)
        if [[ ! -x /usr/lib/systemd/systemd-cryptsetup ]]; then packages+=(systemd-cryptsetup); fi
        apt-get install -y --no-install-recommends "${packages[@]}"
    fi
    test -x /usr/lib/systemd/systemd-cryptsetup
    if command -v update-initramfs; then dpkg-query -S /usr/sbin/update-initramfs; fi
    local uuid
    uuid=$(cryptsetup luksUUID /dev/vdc)
    echo "safixroot UUID=$uuid /run/safix-for-initrd/unlock luks,x-initrd.attach" >/etc/crypttab
    echo "rd.luks.name=$uuid=safixroot" >/root/luks-args
    cat >/etc/dracut.conf.d/10-encrypted-root.conf <<'CONF'
add_dracutmodules+=" crypt systemd unlockprobe "
install_items+=" /etc/crypttab "
add_drivers+=" virtio_blk virtio_pci ext4 "
CONF
    local module=/usr/lib/dracut/modules.d/98unlockprobe
    mkdir "$module"
    cat >"$module/module-setup.sh" <<'SH'
#!/bin/bash
install() {
    inst_multiple sha256sum
    inst_hook pre-udev 02 "$moddir/probe.sh"
}
SH
    cat >"$module/probe.sh" <<'SH'
#!/bin/sh
if [ -s /run/safix-for-initrd/unlock ]; then
    sha256sum /run/safix-for-initrd/unlock >/run/unlock.digest
fi
SH
    chmod 755 "$module"/*.sh
}

select_kernel() {
    local version=$1 prefix
    prefix=$(</root/boot-prefix)
    test -s "/boot/vmlinuz-$version"
    local image grub=/boot/grub
    image=$(boot_image "$version")
    test -s "/boot/$image"
    if [[ -f /etc/fedora-release ]]; then grub=/boot/grub2; fi
    cat >"$grub/grub.cfg" <<GRUB
serial --unit=0 --speed=115200
terminal_output serial
set timeout=0
menuentry 'Encrypted root' {
    echo 'safix: loading encrypted root kernel'
    linux $prefix/vmlinuz-$version root=/dev/mapper/safixroot ro console=ttyS0 $(cat /root/luks-args)
    initrd $prefix/$image
    echo 'safix: starting encrypted root kernel'
}
GRUB
    echo "$version" >/root/selected-kernel
    sync
}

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

fat_boot() {
    apt-get install -y --no-install-recommends dosfstools
    mkfs.fat -F32 /dev/vdc
    local kernel image
    kernel=$(uname -r)
    image=/boot/initrd.img-$kernel
    mount -t vfat -o umask=0077 /dev/vdc /mnt
    cp "$image" "/boot/vmlinuz-$kernel" /mnt
    umount /mnt
    mount -t vfat -o umask=0077 /dev/vdc /boot
    if safix host setup web --initrd-identity /root/early.txt --accept-unencrypted-identity --yes >/run/refusal 2>&1; then exit 1; fi
    local refusal
    refusal=$(</run/refusal)
    printf '%s\n' "${refusal//│/ }" | tr -s '[:space:]' ' ' | grep -F 'requires hard links and Unix modes on /boot (found vfat)'
    test ! -e /var/lib/safix/setup.json
    install -d -m 0700 /etc/safix
    safix host seal-initrd /etc/safix/early.cred </root/early.txt >/dev/null
    rm /root/early.txt
    safix host setup web --sealed-initrd-identity /etc/safix/early.cred --from /root/bundle --yes
    safix host update --from /root/bundle
    check_status current
    test -s "/boot/.safix-previous/initrd.img-$kernel"
    safix host remove --yes
    test ! -e /boot/.safix-previous
    list_image "$image" >/run/contents
    if grep -F 'etc/safix-initrd/identity.' /run/contents; then exit 1; fi
    echo 'FAT: plaintext refused, sealed image installed and removed.'
}

prepare() {
    [[ -c /dev/tpmrm0 && -b /dev/vdc ]]
    [[ $(blockdev --getsize64 /dev/vdc) == 10737418240 && -z $(wipefs --noheadings /dev/vdc) ]]
    swapoff -a
    mount -t ramfs -o mode=0700 ramfs /root
    touch /root/safix-ci-guest
    if [[ ${1:-false} == true ]]; then plaintext=true; else plaintext=false; fi
    export plaintext
    bash guest.sh prepare "${1:-false}"
    if [[ ! -f /etc/fedora-release ]]; then
        printf 'MODULES=dep\nCOMPRESS=gzip\n' >/etc/initramfs-tools/conf.d/safix-test
        apt-get install -y --no-install-recommends tpm2-tools cryptsetup-initramfs libtss2-tcti-device0t64 \
            libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64
    fi
    if [[ ${1:-false} == fat ]]; then
        fat_boot
        return
    fi
    unlock | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --iter-time 50 --key-file - /dev/vdc
    if head -c 32 /dev/urandom | cryptsetup open --test-passphrase --key-file - /dev/vdc; then exit 1; fi
    unlock | cryptsetup open --key-file - /dev/vdc safixroot
    mkfs.ext4 -q /dev/mapper/safixroot
    local boot prefix=
    boot=$(findmnt -n -o SOURCE -T /boot)
    [[ $boot == /dev/vda* ]]
    if ! mountpoint -q /boot; then prefix=/boot; fi
    if [[ -f /etc/fedora-release ]]; then
        [[ $boot == /dev/vda*'[/boot]' ]]
        prefix=/boot
    fi
    echo 'safixroot /dev/vdc none luks,initramfs' >/etc/crypttab
    : >/root/luks-args
    local builder=initramfs-tools
    if [[ ${1:-false} == dracut ]]; then
        builder=dracut
        dracut_root
    else
        cat >/etc/initramfs-tools/hooks/unlockprobe <<'SH'
#!/bin/sh
set -e
case ${1:-} in prereqs) exit 0;; esac
. /usr/share/initramfs-tools/hook-functions
copy_exec /usr/bin/sha256sum /usr/bin/sha256sum
SH
        chmod 755 /etc/initramfs-tools/hooks/unlockprobe
        cat >/etc/initramfs-tools/scripts/init-premount/unlockprobe <<'SH'
#!/bin/sh
case ${1:-} in prereqs) echo safix; exit 0;; esac
if [ -s /run/safix-for-initrd/unlock ]; then
    /usr/bin/sha256sum /run/safix-for-initrd/unlock >/run/unlock.digest
fi
SH
        chmod 755 /etc/initramfs-tools/scripts/init-premount/unlockprobe
    fi
    if [[ ${1:-false} == true ]]; then
        safix host setup web --initrd-identity /root/early.txt --accept-unencrypted-identity --yes
    else
        install -d -m 0700 /etc/safix
        recipient=$(age-keygen -y /root/early.txt)
        [[ $(safix host seal-initrd /etc/safix/early.cred </root/early.txt) == "$recipient" ]]
        if safix host seal-initrd /etc/safix/early.cred --generate; then exit 1; fi
        test ! -e /etc/safix/early.cred.previous
        [[ $(safix host verify-initrd /etc/safix/early.cred) == "$recipient" ]]
        safix host seal-initrd /etc/safix/unrelated.cred --generate >/dev/null
        if safix host setup web --sealed-initrd-identity /etc/safix/unrelated.cred --from /root/bundle --yes >/run/refusal 2>&1; then exit 1; fi
        grep -F 'safix::boot_identity' /run/refusal
        test ! -e /var/lib/safix/setup.json
        rm /etc/safix/unrelated.cred
        rm /root/early.txt
        safix host setup web --sealed-initrd-identity /etc/safix/early.cred --from /root/bundle --yes 2>&1 | tee /run/preview
        grep -F "Boot builder: $builder. TPM 2.0: usable." /run/preview
    fi
    if [[ $builder == initramfs-tools ]]; then
        local line='safixroot /dev/vdc unlock luks,initramfs,keyscript=/lib/cryptsetup/scripts/safix'
        if [[ ${1:-false} != true ]]; then grep -Fx "$line" /run/preview; fi
        test -x /lib/cryptsetup/scripts/safix
        echo "$line" >/etc/crypttab
    fi
    echo 'Building the first boot image'
    safix host update --from /root/bundle
    if [[ $builder == initramfs-tools ]]; then
        echo 'other /dev/vdd ../invalid luks,keyscript=/lib/cryptsetup/scripts/safix' >>/etc/crypttab
        safix host status --json | python3 -c 'import json, sys; assert json.load(sys.stdin)["boot"]["brokenCrypttabLines"] == [2]'
        echo "$line" >/etc/crypttab
    fi
    if [[ ${1:-false} != true ]]; then
        image=/boot/$(boot_image "$(uname -r)")
        [[ $(stat -c %a "$image") == 600 ]]
        list_image "$image" >/run/contents
        grep -F 'etc/safix-initrd/identity.cred' /run/contents
        if grep -F 'etc/safix-initrd/identity.txt' /run/contents; then exit 1; fi
        check_status current
        ln -s "vmlinuz-$(uname -r)" /boot/vmlinuz-ci-old
        check_status ci-old
        cp "/boot/.safix-previous/${image##*/}" "/boot/$(boot_image ci-old)"
        check_status ci-old
        rm "/boot/$(boot_image ci-old)" /boot/vmlinuz-ci-old
        check_status current
    fi
    echo 'Preparing the encrypted root filesystem'
    echo "$prefix" >/root/boot-prefix
    uname -r >/root/first-kernel
    unlock | sha256sum | cut -d' ' -f1 >/root/first.digest
    select_kernel "$(uname -r)"
    mount /dev/mapper/safixroot /mnt
    cp -ax /. /mnt
    cp -a /root/. /mnt/root/
    echo '/dev/mapper/safixroot / ext4 defaults 0 1' >/mnt/etc/fstab
    if [[ -f /etc/fedora-release ]]; then
        echo "${boot%%\[*} /boot btrfs subvol=/boot 0 0" >>/mnt/etc/fstab
        # cp -x stops at Btrfs subvolumes, including the tester's home.
        findmnt -t btrfs -o TARGET,FSROOT
        for subvolume in /home /var /var/lib /var/log; do
            if mountpoint -q "$subvolume"; then cp -ax "$subvolume/." "/mnt$subvolume/"; fi
        done
        test -f /mnt/home/tester/luks.sh
        test -f /mnt/var/lib/safix/setup.json
        setfiles -F -r /mnt /etc/selinux/targeted/contexts/files/file_contexts /mnt/root /mnt/home
    elif [[ -z $prefix ]]; then
        echo "$boot /boot ext4 defaults 0 2" >>/mnt/etc/fstab
    else
        echo "$boot /mnt ext4 defaults 0 2" >>/mnt/etc/fstab
        echo '/mnt/boot /boot none bind,x-systemd.requires-mounts-for=/mnt 0 0' >>/mnt/etc/fstab
    fi
    umount /mnt
    cryptsetup close safixroot
    sync
    echo 'Encrypted root ready for the first reboot'
}

upgrade() {
    local package=linux-image-amd64 kernel
    if grep -qx 'ID=ubuntu' /etc/os-release; then package=linux-image-virtual; fi
    if [[ -f /etc/fedora-release ]]; then
        dnf -y install kernel-core kernel-modules-core
    else
        apt-cache policy "$package"
        apt-get install -y --no-install-recommends "$package"
    fi
    for kernel in /boot/vmlinuz-*; do
        kernel=${kernel##*/vmlinuz-}
        [[ $kernel == *rescue* ]] && continue
        [[ $kernel == "$(uname -r)" ]] && continue
        echo "Checking both images before booting $kernel"
        check_status current
        echo "$kernel" >/root/upgraded-kernel
        select_kernel "$kernel"
        echo "Selected the new kernel: $kernel"
        return
    done
    echo 'No additional kernel installed' >&2
    exit 1
}

rotate() (
    cd /root/repo
    exec 3< <(unlock)
    wait "$!"
    head -c 24 /dev/urandom | base64 | safix set alice unlock
    unlock | sha256sum | cut -d' ' -f1 >/root/rotated.digest
    if cmp -s /root/first.digest /root/rotated.digest; then exit 1; fi
    safix bundle web --output /root/rotated
    cryptsetup luksAddKey --pbkdf pbkdf2 --iter-time 50 --key-file /proc/self/fd/3 /dev/vdc <(unlock)
    safix host update --from /root/rotated
    check_status current
    select_kernel "$(uname -r)"
)

failed_update() {
    local cred=/etc/safix/early.cred image before
    image=/boot/$(boot_image "$(uname -r)")
    before=$(sha256sum "$image")
    mv "$cred" "$cred.saved"
    if [[ $1 == damaged ]]; then head -c 32 "$cred.saved" >"$cred"; fi
    if command -v update-initramfs >/dev/null; then
        if update-initramfs -u -k "$(uname -r)"; then exit 1; fi
    elif dracut --force "$image" "$(uname -r)"; then
        exit 1
    fi
    mv "$cred.saved" "$cred"
    [[ $(sha256sum "$image") == "$before" ]]
    select_kernel "$(uname -r)"
}

case $1 in
reseal)
    cd /root/repo
    cred=/etc/safix/early.cred
    # This is a disposable swtpm in a running guest, after recovery was tested on a snapshot.
    tpm2_clear
    if safix host verify-initrd "$cred"; then exit 1; fi
    replacement=$(safix host seal-initrd "$cred" --generate --replace)
    test -s "$cred.previous"
    safix host status --json | python3 -c 'import json, sys; assert not json.load(sys.stdin)["boot"]["identityReady"]'
    python3 - "$replacement" <<'PY'
import pathlib, re, sys
declaration = pathlib.Path('safix.toml')
old = declaration.read_text()
text, n = re.subn(r'(\[users\.early\]\nrecipient = ")age1[0-9a-z]+"', r'\g<1>' + sys.argv[1] + '"', old)
assert n == 1 and old != text
declaration.write_text(text)
PY
    safix fix --yes
    safix bundle web --output /root/resealed
    safix host update --from /root/resealed
    check_status current
    select_kernel "$(</root/upgraded-kernel)"
    ;;
prepare) prepare "${2:-false}" ;;
upgrade) upgrade ;;
rotate) rotate ;;
rollback)
    safix host rollback
    check_status current
    select_kernel "$(</root/first-kernel)"
    ;;
missing | damaged) failed_update "$1" ;;
remove)
    if [[ ${2:-} == detach ]]; then echo 'safixroot /dev/vdc none luks,initramfs' >/etc/crypttab; fi
    safix host remove --yes
    if [[ ! -e /usr/lib/dracut/modules.d/98unlockprobe ]]; then
        if [[ ${2:-} == detach ]]; then
            test ! -e /lib/cryptsetup/scripts/safix
        else
            test -x /lib/cryptsetup/scripts/safix
        fi
    fi
    test ! -e /boot/.safix-previous
    test ! -e /var/lib/safix/setup.json
    for image in /boot/initrd.img-* /boot/initramfs-*.img; do
        [[ -f $image ]] || continue
        list_image "$image" >/run/contents
        if grep -F 'etc/safix-initrd/' /run/contents; then exit 1; fi
    done
    select_kernel "$(uname -r)"
    echo 'Removed boot files and checked all images'
    ;;
verify)
    echo 'Checking the running encrypted system'
    if [[ -f /etc/fedora-release ]]; then
        getenforce | grep -Fx Enforcing
        if ! systemctl is-active safix.service; then
            journalctl -b -u safix.service --no-pager
            exit 1
        fi
    fi
    findmnt -n -o SOURCE / | grep -Fx /dev/mapper/safixroot
    cryptsetup status safixroot | grep -F /dev/vdc
    findmnt -n -o SOURCE /boot | grep -E '^/dev/vda'
    echo "Booted $(uname -r); selected $(</root/selected-kernel)"
    [[ $(uname -r) == "$(</root/selected-kernel)" ]]
    test -s /run/unlock.digest || { echo 'Missing initrd key digest' >&2; exit 1; }
    if [[ $(cut -d' ' -f1 /run/unlock.digest) != "$(cat "/root/${2:-first}.digest")" ]]; then
        echo 'The early key did not match the selected slot' >&2
        exit 1
    fi
    echo 'The expected key opened the root'
    if [[ ${2:-first} == rotated ]]; then [[ $(uname -r) != "$(</root/first-kernel)" ]]; fi
    if [[ ${3:-} == inspect ]]; then bash guest.sh verify; fi
    dmesg | grep -F 'safix: initrd installation succeeded'
    if [[ -e /run/safix-for-initrd || -e /run/safix.d-for-initrd ]]; then
        stat -c '%n %F' /run/safix{,.d}-for-initrd || true
        findmnt --mountpoint /run/safix.d-for-initrd || true
        exit 1
    fi
    test -s /run/safix/session
    echo "LUKS root opened: $(uname -r) slot ${2:-first}"
    ;;
*) exit 1 ;;
esac
