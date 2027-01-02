#!/usr/bin/env bash
# Reboot the same NixOS closure on both sides of each injected fault.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $SAFIX_HOST_CI == disposable ]]

fault() {
    local problem=$1 expected=$2
    echo "Startup fault: $platform $BOOT_MODE updates=$updates: $problem"
    cp "$record" "$work/confirmed"
    if ! $updates; then age_confirmation; fi
    if [[ $problem == identity ]]; then
        remote mv "$MACHINE_IDENTITY" /root/absent
    else
        remote touch "/root/$problem"
    fi
    reboot_guest
    remote test ! -e "$store/token"
    remote safix host status --json >"$work/status"
    jq -e --arg expected "$expected" '
        .installation == null and (.lastAttempt.result // "none") == $expected' "$work/status" || {
        jq '{installed: (.installation != null), lastAttempt, interrupted}' "$work/status"
        exit 1
    }
    if safix deploy --status web --json >"$work/comparison"; then exit 1; fi
    jq -e 'any(.machines[]; .name == "web" and .status == "unknown")' "$work/comparison"
    if $updates; then refuse past_deadline; else refuse; fi
    if [[ $problem == identity ]]; then
        remote mv /root/absent "$MACHINE_IDENTITY"
    else
        remote rm "/root/$problem"
    fi
    reboot_guest
    remote systemctl is-active client.service
    verify
    remote safix host status --json | jq -e --argjson channel "$updates" '
        .installation != null and .installation.channel == $channel and
        any(.installation.evidence[].actions[]; .unit == "client.service" and .action == "restart" and .result == "succeeded")'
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

fault skip-install none
fault identity none
fault no-sops failed
fault block-mount failed
fault kill-installer pending
