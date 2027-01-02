#!/usr/bin/env bash
# Each fault starts with a confirmation old enough to revoke the previous login.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $SAFIX_HOST_CI == disposable ]]

begin_fault() {
    echo "Startup fault: $platform: $1"
    cp "$record" "$work/confirmed"
    age_confirmation
}

unconfirmed() {
    local result=$1 reason=$2 rc=0
    remote safix host status --json | jq -e --arg result "$result" '
        .installation == null and
        (if $result == "none" then .lastAttempt == null else .lastAttempt.result == $result end)'
    if safix deploy --status web --json >"$work/comparison"; then exit 1; fi
    jq -e --arg reason "$reason" 'any(.machines[]; .name == "web" and .status == "unknown" and .reason == $reason)' "$work/comparison"
    named >"$work/rejected" 2>"$work/refusal" || rc=$?
    if [[ -f $work/retire-called ]]; then echo 'Retirement was attempted without startup evidence' >&2; exit 1; fi
    [[ $rc != 0 ]]
    grep -F "web: $reason" "$work/refusal" "$work/rejected"
    database both
}

# launchctl kickstart returns before the daemon has written the installation receipt.
kick_install() {
    remote launchctl kickstart -kp system/org.safix.install
    for _ in {1..40}; do
        if remote launchctl print system/org.safix.install | grep 'state = not running' >/dev/null; then return; fi
        sleep 1
    done
    return 1
}

repair() {
    case $platform in
        debian | noble | fedora) remote systemctl restart safix.service client.service ;;
        alpine)
            remote rc-service safix restart
            remote rc-service client restart
            ;;
        macos)
            kick_install
            remote launchctl kickstart -k "system/$unit"
            ;;
    esac
    verify
    remote safix host status --json | jq -e '.installation != null and all(.installation.actions[]; .result == "succeeded")'
    if jq -e '.confirmation.since != null' "$record" >/dev/null; then
        refuse
        jq -e '.confirmation.since == null' "$record"
    fi
    named | jq -e '.result.waitingUntil != null'
    jq -e --slurpfile old "$work/confirmed" '
        .confirmation.since > $old[0].confirmation.since and .confirmation.machines != $old[0].confirmation.machines' "$record"
    [[ ! -f $work/retire-called ]]
    database both
}

failed_start() {
    if [[ $platform == macos ]]; then
        kick_install
    else
        reboot_guest
        remote test ! -e "$store/token"
    fi
}

begin_fault 'startup job never ran'
case $platform in
    debian | noble | fedora)
        remote systemctl disable client.service safix.service
        reboot_guest
        remote systemctl enable safix.service client.service
        ;;
    alpine)
        remote rc-update del client default
        remote rc-update del safix boot
        reboot_guest
        remote rc-update add safix boot
        remote rc-update add client default
        ;;
    macos)
        # A hosted Mac cannot reboot. Leave valid records tagged with a different boot session.
        for file in installation attempt; do
            remote cat "$state/$file.json" | jq '.boot = "00000000-0000-0000-0000-000000000000"' |
                remote tee "$state/$file.json.new" >/dev/null
            remote chmod 600 "$state/$file.json.new"
            remote mv "$state/$file.json.new" "$state/$file.json"
        done
        ;;
esac
unconfirmed none 'not installed since startup'
repair

begin_fault 'missing identity'
remote mv "$state/identity.txt" "$state/absent"
failed_start
unconfirmed failed 'last attempt failed'
remote mv "$state/absent" "$state/identity.txt"
repair

sops=/usr/local/bin/sops
if [[ $platform == macos ]]; then sops=$tools/bin/sops; fi
begin_fault 'missing sops'
remote mv "$sops" "$sops.disabled"
failed_start
unconfirmed failed 'last attempt failed'
remote mv "$sops.disabled" "$sops"
repair

begin_fault 'blocked mount point'
remote umount "$store.d"
remote rmdir "$store.d"
remote touch "$store.d"
case $platform in
    debian | noble | fedora) if remote systemctl restart safix.service; then exit 1; fi ;;
    alpine) if remote rc-service safix restart; then exit 1; fi ;;
    macos) kick_install ;;
esac
unconfirmed failed 'last attempt failed'
remote rm "$store.d"
repair

begin_fault 'installer killed during decryption'
remote mv "$sops" "$sops.disabled"
remote tee "$sops" >/dev/null <<'SH'
#!/bin/sh
if test -r "/proc/$PPID/comm"; then parent=$(cat "/proc/$PPID/comm"); else parent=$(ps -p "$PPID" -o comm=); fi
case $parent in
    safix|*/safix) kill -KILL "$PPID" ;;
esac
exit 1
SH
remote chmod 755 "$sops"
failed_start
unconfirmed pending 'last attempt interrupted'
remote mv "$sops.disabled" "$sops"
repair

if [[ $platform == debian || $platform == fedora ]]; then
    replace_index() {
        remote bash -eu <<'SH'
mkdir -p /etc/systemd/system/safix.service.d
cat >/etc/systemd/system/safix.service.d/index.conf <<'UNIT'
[Service]
ExecStartPre=/bin/cp -p /var/lib/safix/index.json /var/lib/safix/another.json
ExecStartPre=/bin/mv /var/lib/safix/another.json /var/lib/safix/index.json
UNIT
SH
    }
    begin_fault 'index replaced and installer never ran'
    replace_index
    remote bash -eu <<'SH'
echo 'ExecStartPre=/bin/false' >>/etc/systemd/system/safix.service.d/index.conf
SH
    failed_start
    remote systemctl is-failed safix.service
    unconfirmed none 'not installed since startup'
    remote rm /etc/systemd/system/safix.service.d/index.conf
    remote systemctl daemon-reload
    repair

    begin_fault 'index replaced before successful installation'
    replace_index
    reboot_guest
    remote systemctl is-active safix.service client.service
    verify
    refuse
    jq -e '.confirmation.since == null' "$record"
    remote rm /etc/systemd/system/safix.service.d/index.conf
    remote systemctl daemon-reload
    named | jq -e '.result.waitingUntil != null'
    jq -e --slurpfile old "$work/confirmed" '
        .confirmation.since > $old[0].confirmation.since and .confirmation.machines != $old[0].confirmation.machines' "$record"
    database both
fi
