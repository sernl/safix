#!/usr/bin/env bash
# Source after a confirmed deployment, before advancing its waiting period.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $SAFIX_HOST_CI == disposable ]]
reboot_guest() {
    local before after
    before=$(remote cat /proc/sys/kernel/random/boot_id)
    if [[ $platform == nixos ]]; then
        BOOT_VM=1 PROJECT=$PWD "$nix" build --impure --file "$source_dir/rotation-generation.nix" --out-link "$work/booted"
        remote systemctl poweroff --no-block
        wait "$vm_pid"
        (cd "$work" && exec booted/bin/run-web-vm >console-after 2>&1) &
        vm_pid=$!
    else
        remote systemctl reboot --no-block
    fi
    for _ in {1..75}; do
        if after=$(remote cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [[ -n $after && $after != "$before" ]]; then
            echo "Fresh boot: $platform"
            return
        fi
        sleep 2
    done
    return 1
}

standalone_schedule() {
    remote loginctl enable-linger tester
    remote bash -ec '"systemctl start user@$(id -u tester).service"'
    remote install -m 644 /dev/stdin /home/tester/rotation-pair.sh <"$source_dir/rotation-pair.sh"
    remote sudo -u tester -H env SAFIX_HOST_CI=disposable bash -se -- /home/tester standalone <"$source_dir/rotation-operator.sh"
    echo "$platform: systemd user timer committed only the good value despite a failing notifier"
}

failed_boot() {
    # Start another rotation so a stale success could actually authorize deletion.
    named | jq -e '.result.action == "rotate" and .result.waitingUntil != null'
    age_confirmation
    remote mv "$state/identity.txt" "$state/absent"
    reboot_guest
    remote systemctl is-failed safix.service
    remote test ! -e "$store/token"
    local failures=0
    unknown() {
        if ! remote safix host status --json | jq -e '.installation == null'; then
            echo "Unexpected installation evidence: $1" >&2
            failures=1
        fi
        # Ask the controller too, without risking revocation on an old receiver.
        touch "$work/block-retirement"
        if named >"$work/rejected" 2>"$work/refusal" || ! grep -F web "$work/refusal" "$work/rejected"; then
            echo "Controller did not name web: $1" >&2
            failures=1
        fi
        rm "$work/block-retirement"
        [[ $(cat "$work/events") == $'change\nretire\nchange' ]]
    }
    unknown 'identity unavailable at boot'
    remote mv "$state/absent" "$state/identity.txt"
    remote systemctl restart safix.service client.service
    verify
    # Replace the index before the installer can run on the next boot. Keep
    # identical bytes: a hash match alone must not authenticate a new inode.
    remote bash -eu <<'SH'
mkdir -p /etc/systemd/system/safix.service.d
cat >/etc/systemd/system/safix.service.d/index.conf <<'UNIT'
[Service]
ExecStartPre=/bin/cp /var/lib/safix/index.json /var/lib/safix/another.json
ExecStartPre=/bin/mv /var/lib/safix/another.json /var/lib/safix/index.json
ExecStartPre=/bin/false
UNIT
SH
    reboot_guest
    remote systemctl is-failed safix.service
    remote test ! -e "$store/token"
    unknown 'index replaced before installation'
    [[ $failures == 0 ]]
}

if [[ $platform != nixos ]]; then standalone_schedule; fi
if [[ $platform != fedora ]]; then
    cp "$record" "$work/pre-boot"
    reboot_guest
    remote systemctl is-active client.service
    verify
    remote systemd-run --quiet --pipe --wait cat "$store/token" |
        curl -fsS --data-binary @- "http://127.0.0.1:$port/login" | grep -qx yes
    if [[ $platform == nixos ]]; then
        refuse
        jq -e '.confirmation.since == null' "$record"
        named | jq -e '.result.waitingUntil != null'
        jq -e --slurpfile old "$work/pre-boot" '.confirmation.since > $old[0].confirmation.since and .confirmation.machines != $old[0].confirmation.machines' "$record"
    else
        named | jq -e '.result.waitingUntil != null'
        jq -e --slurpfile old "$work/pre-boot" '.confirmation == $old[0].confirmation' "$record"
    fi
    database both
fi
