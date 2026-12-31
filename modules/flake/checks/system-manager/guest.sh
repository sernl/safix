#!/usr/bin/env bash
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
if [[ $1 == prepare ]]; then
    grep -qx 'VERSION_ID="24.04"' /etc/os-release
    [[ -z $(swapon --show --noheadings) ]]
    install -m 0700 guest.sh /root/safix-guest
    install -m 0600 token.digest early.digest /root/
    ln -s "$2/bin" /root/nix-bin
    ln -s "$3" /root/installed
    ln -s "$4" /root/removed
    cat >/etc/systemd/system/safix-observer.service <<'UNIT'
[Unit]
Description=Observe secret delivery without pulling in the installer or the reader
After=safix-install-users-secrets.service userborn.service safix-install-secrets.service safix-reader.service
[Service]
Type=oneshot
RemainAfterExit=yes
Environment=SAFIX_HOST_CI=disposable
ExecStart=/root/safix-guest observe
[Install]
WantedBy=multi-user.target
UNIT
    systemctl enable safix-observer.service
fi
cd /root
export PATH=/root/nix-bin:/usr/bin:/bin:/usr/sbin:/sbin
switch() {
    "/root/$1/bin/register-profile"
    "/root/$1/bin/activate"
}
absent() {
    for path in /run/safix{,-for-users} /run/safix.d{,-for-users}; do
        [[ ! -e $path && ! -L $path ]]
    done
    for unit in safix-install-secrets safix-install-users-secrets safix-reader; do
        [[ $(systemctl show -p LoadState --value "$unit.service") == not-found ]]
    done
}
ordered() {
    local end start
    end=$(systemctl show -p ActiveEnterTimestampMonotonic --value "$1.service")
    start=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$2.service")
    ((end > 0 && end <= start))
}
present() {
    for mount in /run/safix.d{,-for-users}; do
        [[ $(findmnt -n -o FSTYPE -M "$mount") == ramfs ]]
    done
    [[ $(stat -c '%U:%G:%a' /run/safix/token) == safix-reader:safix-reader:400 ]]
    [[ $(stat -c '%u:%g:%a' /run/safix-for-users/early) == 0:0:400 ]]
    [[ $(runuser -u safix-reader -- sha256sum /run/safix/token | cut -d' ' -f1) == "$(<token.digest)" ]]
    [[ $(sha256sum /run/safix-for-users/early | cut -d' ' -f1) == "$(<early.digest)" ]]
    systemctl is-active safix-reader.service
}
case $1 in
    prepare)
        switch installed
        present
        ;;
    reboot)
        echo "$2" >phase
        cp /proc/sys/kernel/random/boot_id previous-boot
        systemctl reboot --no-block
        ;;
    observe)
        phase=$(<phase)
        trap 'echo "safix observer: $phase" >/dev/ttyS0' EXIT
        trap 'echo "observation failed at line $LINENO" >&2' ERR
        [[ $(<previous-boot) != "$(</proc/sys/kernel/random/boot_id)" ]]
        [[ -z $(swapon --show --noheadings) && -z $(who) ]]
        case $phase in
            installed)
                present
                ordered safix-install-users-secrets userborn
                ordered userborn safix-install-secrets
                ordered safix-install-secrets safix-reader
                echo 'Before login: both ramfs stores match, ownership and reader service order verified.'
                ;;
            removed)
                absent
                echo 'Before login: no installer, reader, store, or current symlink remains.'
                ;;
            wrong)
                systemctl is-failed safix-install-users-secrets.service
                [[ ! -e /run/safix/token && ! -e /run/safix-for-users/early ]]
                [[ $(systemctl show -p ActiveState --value safix-reader.service) != active ]]
                journalctl -b -u safix-install-users-secrets.service --no-pager -o cat | grep -F 'no identity'
                ;;
            *) exit 1 ;;
        esac
        ;;
    verify)
        journalctl -b -u 'safix-install-*' -u safix-reader -u userborn -u safix-observer --no-pager
        [[ $(<phase) == "$2" ]]
        systemctl is-active safix-observer.service
        case $2 in
            installed)
                switch removed
                absent
                ;;
            removed)
                switch installed
                present
                ;;
            wrong) echo 'Ubuntu reached multi-user.target with the wrong identity.' ;;
            *) exit 1 ;;
        esac
        ;;
    *) exit 1 ;;
esac
