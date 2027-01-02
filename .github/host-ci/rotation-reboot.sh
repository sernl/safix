#!/usr/bin/env bash
# Source after a confirmed deployment, before advancing its waiting period.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $SAFIX_HOST_CI == disposable ]]
reboot_guest() {
    local before after
    before=$(remote cat /proc/sys/kernel/random/boot_id)
    if [[ $platform == nixos ]]; then
        if [[ ! -e $work/booted ]]; then BOOT_VM=1 build_generation booted; fi
        remote systemctl poweroff --no-block || [[ $? == 255 ]]
        wait "$vm_pid"
        (cd "$work" && exec booted/bin/run-web-vm >console-after 2>&1) &
        vm_pid=$!
    elif [[ $platform == alpine ]]; then
        remote reboot || [[ $? == 255 ]]
    else
        remote systemctl reboot --no-block || [[ $? == 255 ]]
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

if [[ $platform == debian || $platform == fedora ]]; then standalone_schedule; fi
if [[ $platform != nixos ]]; then
    source "$source_dir/rotation-faults.sh"
elif [[ -n ${BOOT_MODE:-} ]]; then
    source "$source_dir/rotation-managed-faults.sh"
fi
cp "$record" "$work/pre-boot"
index_identity() {
    remote stat -f -c %T "$state/index.json"
    remote cat "$state/installation.json" | jq -c '.stamp'
}
if ! $managed; then index_identity; fi
reboot_guest
if ! $managed; then index_identity; fi
if [[ $platform == alpine ]]; then
    remote rc-service client status
    remote cat "$store/token" |
        curl -fsS --data-binary @- "http://127.0.0.1:$port/login" | grep -qx yes
else
    remote systemctl is-active client.service
    remote systemd-run --quiet --pipe --wait cat "$store/token" |
        curl -fsS --data-binary @- "http://127.0.0.1:$port/login" | grep -qx yes
fi
verify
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
