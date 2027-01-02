#!/usr/bin/env bash
# Source from the fleet and fetch checks on a disposable macOS runner.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]

mac_receiver() {
    local work=$1
    ssh-keygen -q -t ed25519 -N '' -f "$work/host"
    sudo install -m 644 "$work/client.pub" /private/var/db/safix-tools/authorized
    cat >"$work/receiver" <<'EOF'
#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
    'sudo -n safix host receive') exec sudo -n /private/var/db/safix-tools/bin/safix host receive ;;
    'sudo -n safix host status --json') exec sudo -n /private/var/db/safix-tools/bin/safix host status --json ;;
    *) exit 1 ;;
esac
EOF
    sudo install -m 755 "$work/receiver" /private/var/db/safix-tools/receiver
    sudo /usr/sbin/sshd -f /dev/null -h "$work/host" -p 2234 \
        -o AuthorizedKeysFile=/private/var/db/safix-tools/authorized -o UsePAM=yes \
        -o ListenAddress=127.0.0.1 -o "PidFile=$work/pid" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
        -o 'ForceCommand=/private/var/db/safix-tools/receiver'
    printf 'Host web\n    Port 2234\n    User %s\n' "$(id -un)" >>"${2:-$work/base}"
    printf '[127.0.0.1]:2234 %s\n' "$(cat "$work/host.pub")" >"$work/known"
}
