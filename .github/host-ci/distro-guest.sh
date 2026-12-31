#!/usr/bin/env bash
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable && -f /root/safix-ci-guest && $(id -u) == 0 ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
ID=$(grep '^ID=' /etc/os-release | cut -d= -f2)
echo "$ID: $1"
if [[ $ID == fedora ]]; then
    getenforce | grep -x Enforcing
    trap 'journalctl -b -u nginx -u safix --no-pager; dmesg | grep -F "safix:"; ausearch -m avc -i | grep -Ei "safix|httpd_t|nginx"' ERR
fi
check_avc() {
    systemctl is-active auditd
    local rc=0 denials
    denials=$(ausearch -m avc -i) || rc=$?
    [[ $rc == 0 || ($rc == 1 && -z $denials) ]]
    if grep -Ei 'safix|nginx|httpd_t' <<<"$denials"; then exit 1; fi
    echo 'No safix or nginx AVC denial.'
}
check_store() {
    test -s /run/safix/session
    if [[ $ID == fedora ]]; then
        local value
        value=$(realpath /run/safix/session)
        ls -Zd /etc/systemd/system/safix.service /var/lib/safix /run/safix /run/safix.d "$value"
        matchpathcon -V /etc/systemd/system/safix.service /var/lib/safix /run/safix /run/safix.d "$value"
        stat -c %C "$value" | grep -F ':httpd_config_t:'
        findmnt /run/safix.d
        check_avc
    fi
}
# Boot and restart requests can return before nginx has read its files.
check_nginx() {
    local pid
    for _ in {1..30}; do
        pid=$(systemctl show -p MainPID --value nginx)
        if [[ $pid != 0 && $pid != "$1" ]] && systemctl is-active --quiet nginx; then
            grep -aqF ':httpd_t:' "/proc/$pid/attr/current"
            echo "nginx running in httpd_t"
            return
        fi
        sleep 1
    done
    return 1
}
case $1 in
    prepare)
        install -d /usr/local/bin
        if [[ $ID == alpine ]]; then install safix sops /usr/local/bin/; fi
        if [[ $ID == fedora ]]; then
            dnf -y install age nginx audit policycoreutils-python-utils openssh-clients
            semanage fcontext -a -t httpd_config_t '/run/safix\.d/[0-9]+/session'
            restorecon /usr/local/bin/sops
            systemctl enable --now auditd
            mkdir -p /etc/systemd/system/nginx.service.d
            cat >/etc/systemd/system/nginx.service.d/safix.conf <<'EOF'
[Unit]
Requires=safix.service
After=safix.service
EOF
            echo 'ssl_password_file /run/safix/session;' >/etc/nginx/conf.d/safix.conf
            systemctl enable nginx
        else
            cat >/etc/init.d/consumer <<'EOF'
#!/sbin/openrc-run
depend() { need safix; }
start() {
    test -s /run/safix/session || return 1
    sha256sum /run/safix/session > /run/safix.d/consumer
}
EOF
            chmod +x /etc/init.d/consumer
            rc-update add consumer default
        fi
        for name in web early; do age-keygen -pq=false -o "/root/$name.txt"; done
        args=()
        if [[ $ID == fedora ]]; then args=(--initrd-identity /root/early.txt --accept-unencrypted-identity); fi
        safix host setup web --yes "${args[@]}"
        ;;
    deployed)
        check_store
        if [[ $ID == fedora ]]; then
            lsinitrd "/boot/initramfs-$(uname -r).img" | grep -F 'etc/safix-initrd/identity.txt'
        fi
        ;;
    reboot)
        if [[ $ID == fedora ]]; then systemctl reboot --no-block; else reboot; fi
        ;;
    booted)
        [[ -n $2 && $2 != "$(</proc/sys/kernel/random/boot_id)" ]]
        ;;
    verify)
        if [[ $ID == fedora ]]; then
            dmesg | grep -F 'safix: initrd installation succeeded'
            systemctl is-active safix
            check_nginx 0
        else
            rc-service safix status
            rc-service consumer status
            sha256sum -c /run/safix.d/consumer
        fi
        check_store
        ;;
    update | rollback)
        if [[ $ID == fedora ]]; then before=$(systemctl show -p MainPID --value nginx); fi
        if [[ $1 == update ]]; then
            cp -r new /root/bundle
            safix host update --from /root/bundle
        else
            safix host rollback
        fi
        check_store
        if [[ $ID == fedora ]]; then
            check_nginx "$before"
        else
            sha256sum -c /run/safix.d/consumer
        fi
        ;;
    remove)
        if [[ $ID == fedora ]]; then
            systemctl disable --now nginx
        else
            rc-service consumer stop
            rc-update del consumer default
        fi
        safix host remove --yes
        test ! -e /run/safix
        test ! -e /run/safix.d
        if [[ $ID == fedora ]]; then
            check_avc
            dnf -y remove safix
            test ! -e /usr/bin/safix
        fi
        ;;
    removed)
        test ! -e /run/safix
        test ! -e /run/safix.d
        test ! -e /var/lib/safix/setup.json
        if [[ $ID == fedora ]]; then
            test ! -e /etc/systemd/system/safix.service
            if dmesg | grep -F 'safix: initrd installation'; then exit 1; fi
            check_avc
        else
            test ! -e /etc/init.d/safix
            test ! -L /etc/runlevels/boot/safix
        fi
        ;;
    *) exit 2 ;;
esac
