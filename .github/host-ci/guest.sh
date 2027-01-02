#!/usr/bin/env bash
# Run inside the disposable Debian guest only.
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
cd /root
export SAFIX_AGE_KEY_FILE=/root/operator.txt
inspect() (
    cd /root/repo
    mkdir -p /run/inspection
    mount -t ramfs -o mode=0700 ramfs /run/inspection
    trap 'umount /run/inspection' EXIT
    names=(session unlock before)
    if [[ ! -f /etc/fedora-release ]]; then names+=(loader); fi
    for name in "${names[@]}"; do
        safix get alice "$name" >>/run/inspection/patterns
        printf '\n' >>/run/inspection/patterns
    done
    grep -v '^$' /run/inspection/patterns >/run/inspection/values
    [[ $(wc -l </run/inspection/values) == ${#names[@]} ]]
    if [[ -f /etc/safix/early.cred ]]; then
        systemd-creds decrypt --name=safix-initrd /etc/safix/early.cred - |
            grep '^AGE-SECRET-KEY-' >>/run/inspection/values
        [[ $(wc -l </run/inspection/values) == $((${#names[@]} + 1)) ]]
        device=$(findmnt -n -o SOURCE /boot)
        cat /proc/sys/kernel/random/uuid >/boot/safix-inspection-marker
        sync /boot/safix-inspection-marker
        python3 - "${device%%\[*}" <<'PY'
import sys

with open('/run/inspection/values', 'rb') as source:
    patterns = source.read().splitlines()
with open('/boot/safix-inspection-marker', 'rb') as source:
    marker = source.read().strip()
if not marker or not all(patterns):
    sys.exit('Empty inspection pattern')
overlap = max(map(len, [marker, *patterns])) - 1
tail = b''
found = False
with open(sys.argv[1], 'rb') as source:
    while chunk := source.read(4 << 20):
        data = tail + chunk
        if any(pattern in data for pattern in patterns):
            sys.exit('Found a credential on the boot partition')
        found |= marker in data
        tail = data[-overlap:]
if not found:
    sys.exit('Inspection missed the boot partition marker')
PY
        rm /boot/safix-inspection-marker
        echo 'Found marker but no identity or value on the raw boot partition.'
    fi
    image=/boot/initrd.img-$(uname -r)
    if [[ -f /etc/fedora-release ]]; then image=/boot/initramfs-$(uname -r).img; fi
    stat -c 'Boot image mode: %a, owner: %u, group: %g' "$image"
    if command -v update-initramfs >/dev/null; then
        TMPDIR=/run/inspection unmkinitramfs "$image" /run/inspection/files
    else
        mkdir /run/inspection/files
        (cd /run/inspection/files && TMPDIR=/run/inspection lsinitrd --unpack "$image")
    fi
    find / /boot /run/inspection/files -xdev -type f \
        -exec bash -c '
      rc=0
      LC_ALL=C grep -alF -f /run/inspection/values -- "$@" || rc=$?
      [[ $rc == 1 ]]
    ' _ {} +
    echo 'No installed values in regular files or unpacked image.'
    if [[ -f /etc/safix/early.cred ]]; then
        unshare --mount --propagation private bash -eu <<'SH'
root=/run/inspection/files
if [[ -d $root/main ]]; then root=$root/main; fi
test -f "$root/etc/safix-initrd/identity.cred"
mkdir -p "$root"/{proc,sys,dev,run}
for tree in proc sys dev; do mount --bind "/$tree" "$root/$tree"; done
mount -t ramfs -o mode=0700 ramfs "$root/run"
cp /home/tester/null.cred "$root/etc/safix-initrd/identity.cred"
if chroot "$root" /usr/bin/safix host early tpm2 >/run/inspection/refusal 2>&1; then exit 1; fi
grep -F 'Expected a TPM-only systemd credential' /run/inspection/refusal
SH
    fi
)
case $1 in
prepare)
    if [[ -f /etc/fedora-release ]]; then
        getenforce | grep -Fx Enforcing
        restorecon /usr/local/bin/{safix,sops}
        dnf -qy install age git-core openssh-clients tpm2-tools cryptsetup
    else
        apt-get update -q
        apt-get install -y --no-install-recommends age git initramfs-tools grub2-common python3 openssh-client libdigest-sha-perl
    fi
    for key in operator web early; do age-keygen -o "/root/$key.txt"; done
    mkdir repo
    cd repo
    git init -q
    git config user.name test
    git config user.email test@example.invalid
    cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y /root/operator.txt)"
[users.early]
recipient = "$(age-keygen -y /root/early.txt)"
[machines.web]
recipient = "$(age-keygen -y /root/web.txt)"
identity.key_file = "/root/web.txt"
installer.accept_unencrypted_identity = ${plaintext:-true}
installer.initrd_identity = "early"
[profiles.default]
SESSION = { held_by = "alice", shared_with = ["web"], format = "age" }
UNLOCK = { held_by = "alice", shared_with = ["web", "early"], needed_for = "initrd", format = "age" }
BEFORE = { held_by = "alice", shared_with = ["web"], needed_for = "users", format = "age" }
EOF
    names=(session unlock before)
    if [[ ${2:-} != fat && ! -f /etc/fedora-release ]]; then
        echo 'LOADER = { held_by = "alice", shared_with = ["web"], needed_for = "bootloader", accept_unencrypted_boot = true, format = "age" }' >>safix.toml
        names+=(loader)
    fi
    git add safix.toml
    git commit -qm declare
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    for name in "${names[@]}"; do
        head -c 24 /dev/urandom | base64 | safix set alice "$name"
    done
    safix bundle web --output /root/bundle
    if [[ -f /etc/fedora-release ]]; then exit 0; fi
    cat >/etc/grub.d/41_safix_check <<'SH'
#!/bin/sh
if [ -s /run/safix-for-bootloader/loader ]; then touch /root/grub-read-value; fi
SH
    chmod +x /etc/grub.d/41_safix_check
    ;;
no-tpm)
    test ! -e /dev/tpmrm0
    if safix host seal-initrd /root/absent.cred --generate; then exit 1; fi
    test ! -e /root/absent.cred
    systemd-creds encrypt --name=safix-initrd --with-key=auto-initrd - /root/weak.cred </dev/null
    if safix host setup web --sealed-initrd-identity /root/weak.cred --yes >/run/refusal 2>&1; then exit 1; fi
    grep -F 'safix::boot_identity' /run/refusal
    grep -F 'Boot builder: initramfs-tools. TPM 2.0: unavailable.' /run/refusal
    test ! -e /var/lib/safix/setup.json
    rm /root/weak.cred
    ;;
initramfs | dracut)
    if [[ $1 == dracut ]]; then
        apt-get install -y --no-install-recommends dracut
        command -v dracut
        if command -v update-initramfs; then exit 1; fi
    fi
    safix host setup web --initrd-identity /root/early.txt --accept-unencrypted-identity --yes
    image=/boot/initrd.img-$(uname -r)
    cp "$image" /boot/initramfs-0-rescue-ci.img
    safix host update --from /root/bundle
    test -f /root/grub-read-value
    rm /root/grub-read-value
    test ! -e /run/safix-for-bootloader
    test -s /run/safix/session
    cmp -s "/boot/.safix-previous/${image##*/}" /boot/initramfs-0-rescue-ci.img
    test "$(stat -c %a "$image")" = 600
    if [[ $1 == dracut ]]; then
        lsinitrd "$image" | grep -F 'etc/safix-initrd/identity.txt'
    else
        lsinitramfs "$image" | grep -F 'etc/safix-initrd/identity.txt'
    fi
    inspect
    cp /proc/sys/kernel/random/boot_id /root/before-reboot
    ;;
sign)
    cd /root/repo
    if [[ ! -d /root/signed ]]; then
        # shellcheck source=.github/host-ci/sign.sh
        source /root/sign.sh
        sign_installation --machine web
        safix bundle web --output /root/signed
    fi
    roster=$(shasum -a 256 .safix/roster | cut -d ' ' -f1)
    safix host trust --from /root/signed --trusted-roster "$roster"
    safix host update --from /root/signed
    cp /proc/sys/kernel/random/boot_id /root/before-reboot
    ;;
rebuild)
    if [[ $2 == dracut ]]; then
        hook=/etc/safix-dracut/start.sh
        module=/etc/safix-dracut/module-setup.sh
        inject='    inst_multiple age-keygen || exit 1'
        build=(dracut --force "/boot/initrd.img-$(uname -r)" "$(uname -r)")
    else
        hook=/etc/initramfs-tools/scripts/init-premount/safix
        module=/etc/initramfs-tools/hooks/safix
        inject='copy_exec /usr/bin/age-keygen /usr/bin/age-keygen'
        build=(update-initramfs -u -k "$(uname -r)")
    fi
    cp -p "$hook" /root/original
    cp -p "$module" /root/original-module
    trap 'cp -p /root/original "$hook"; cp -p /root/original-module "$module"' EXIT
    head -n 1 /root/original >"$hook"
    echo "if [ \"\${1:-}\" != prereqs ] && [ -f /etc/safix-initrd/identity.txt ]; then" >>"$hook"
    echo "echo 'safix: testing $3' >/dev/kmsg || :" >>"$hook"
    case $3 in
    missing)
        # Omit the tool at build time; dracut need not supply rm in pre-udev.
        local_module=$(</root/original-module)
        [[ $local_module == *'age sops'* ]]
        printf '%s\n' "${local_module/age sops/sops}" >"$module"
        echo 'if command -v age >/dev/null; then echo "safix: age still present" >/dev/kmsg; fi' >>"$hook"
        ;;
    identity)
        if [[ $2 == dracut ]]; then
            head -n -1 /root/original-module >"$module"
            printf '%s\n}\n' "$inject" >>"$module"
        else
            printf '%s\n' "$inject" >>"$module"
        fi
        echo 'age-keygen >/etc/safix-initrd/identity.txt 2>/dev/null || echo "safix: keygen error" >/dev/kmsg' >>"$hook"
        ;;
    damaged) echo "for f in /etc/safix-initrd/????????????????????????????????????????????????????????????????; do : >\"\$f\"; done" >>"$hook" ;;
    clean) ;;
    *) exit 1 ;;
    esac
    echo 'fi' >>"$hook"
    tail -n +2 /root/original >>"$hook"
    "${build[@]}"
    cp /proc/sys/kernel/random/boot_id /root/before-reboot
    ;;
booted)
    # procfs reports zero length; cmp -s can decide from st_size without reading the ID.
    [[ $(</root/before-reboot) != "$(</proc/sys/kernel/random/boot_id)" ]]
    systemctl is-active safix.service
    ;;
verify)
    dmesg | grep -F 'safix:' || true
    if [[ ${2:-clean} == clean ]]; then
        dmesg | grep -F 'safix: initrd installation succeeded'
    else
        dmesg | grep -F "safix: testing $2"
        if dmesg | grep -E 'safix: (keygen error|age still present)'; then exit 1; fi
        dmesg | grep -F 'safix: initrd installation failed; continuing without early values'
    fi
    test -s /run/safix/session
    test -s /run/safix-for-users/before
    test ! -e /run/safix-for-initrd
    findmnt --mountpoint /run/safix.d --types ramfs,tmpfs
    if [[ ${2:-clean} == clean ]]; then inspect; fi
    ;;
remove)
    image=/boot/initrd.img-$(uname -r)
    cp "$image" "$image.old-dkms-ci"
    safix host remove --yes 2>&1 | grep -F 'old-dkms-ci: still contains the safix identity'
    rm "$image.old-dkms-ci" /boot/initramfs-0-rescue-ci.img
    test ! -e /boot/.safix-previous
    test ! -e /run/safix
    test ! -e /run/safix-for-users
    inspect
    ;;
*) exit 1 ;;
esac
