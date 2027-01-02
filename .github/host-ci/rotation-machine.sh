#!/usr/bin/env bash
# The cloud guest tests supply a pinned SSH client and a running VM.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
umask 077
platform=$1
source_dir=${source_dir:-$PWD/.github/host-ci}
unit=client.service
store=/run/safix
state=/var/lib/safix
managed=false
case $platform in
    debian | noble | fedora)
        cleanup() { kill "$pid"; }
        remote bash -eu <<'SH'
cat >/etc/systemd/system/client.service <<'UNIT'
[Unit]
After=safix.service
Requires=safix.service
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'test ! -e /run/block-client && test -s /run/safix/token'
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable client.service
SH
        block() { remote touch /run/block-client; }
        unblock() { remote rm /run/block-client; remote systemctl reset-failed; }
        ;;
    alpine)
        cleanup() { kill "$pid"; }
        unit=client
        remote bash -eu <<'SH'
cat >/etc/init.d/client <<'UNIT'
#!/sbin/openrc-run
depend() { need safix; }
start() { test ! -e /run/block-client && test -s /run/safix/token; }
UNIT
chmod 755 /etc/init.d/client
rc-update add client default
SH
        block() { remote touch /run/block-client; }
        unblock() { remote rm /run/block-client; }
        ;;
    macos | darwin)
        [[ $(uname) == Darwin ]]
        export SOURCE=$PWD
        nix=$(command -v nix)
        account=$(id -un)
        runtime=/private/var/run/safix-user-$(id -u)
        tools=/private/var/db/safix-tools
        export PATH=$tools/bin:/usr/bin:/bin:/usr/sbin:/sbin
        sudo "$(command -v safix)" host setup --user-store "$account" --yes
        work=$(mktemp -d "$runtime/test.XXXXXX")
        deps=$("$nix" build --impure --no-link --print-out-paths --expr '
          let pkgs = (builtins.getFlake (builtins.getEnv "SOURCE")).inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
          in pkgs.buildEnv { name = "rotation-tools"; paths = with pkgs; [ postgresql coreutils jq (python3.withPackages (p: [ p.psycopg2 ])) ]; }')
        pgbin=$deps/bin
        pgpython=$pgbin/python3
        state=/var/db/safix
        store=/var/run/safix
        unit=org.nixos.client
        remote() { sudo env PATH="$tools/bin:/usr/bin:/bin:/usr/sbin:/sbin" "$@"; }
        ssh-keygen -q -t ed25519 -N '' -f "$work/client"
        cat >"$work/config" <<EOF
Host *
    HostName 127.0.0.1
    IdentityFile $work/client
    IdentitiesOnly yes
    UserKnownHostsFile $work/known
    GlobalKnownHostsFile /dev/null
EOF
        source "$source_dir/mac-receiver.sh"
        mac_receiver "$work" "$work/config"
        # The private tmpfs deliberately disallows execution.
        wrappers=$(mktemp -d)
        printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/config" "$@"\n' "$work" >"$wrappers/ssh"
        chmod 700 "$wrappers/ssh"
        # Startup faults remove the receiver's sops, not the operator's.
        if [[ $platform == macos ]]; then cp "$tools/bin/sops" "$wrappers/"; fi
        export PATH=$wrappers:$pgbin:$PATH
        cleanup() { sudo kill "$(sudo cat "$work/pid")"; }
        plist=/Library/LaunchDaemons/$unit.plist
        block() { remote launchctl bootout "system/$unit"; }
        unblock() { remote launchctl bootstrap system "$plist"; }
        if [[ $platform == macos ]]; then
            cat >"$work/client.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>$unit</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>
<string>test -s /var/run/safix/token &amp;&amp; exec /bin/sleep 3600</string></array>
</dict></plist>
EOF
            remote install -m 644 "$work/client.plist" "$plist"
            unblock
        else
            managed=true
        fi
        ;;
    nixos)
        managed=true
        source "$source_dir/rotation-nixos.sh"
        ;;
    *) exit 2 ;;
esac
if $managed; then
    source "$source_dir/rotation-generation.sh"
else
    remote safix host setup web --generate-key --yes
    remote age-keygen -y "$state/identity.txt" >"$work/web.pub"
fi
export SAFIX_AGE_KEY_FILE=$work/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
if [[ -n ${SAFIX_TEST_SQL_BIN:-} ]]; then
    source "$source_dir/rotation-confirm.sh"
    exit 0
fi
mkdir "$work/project"
cd "$work/project"
git init -q
git config user.name alice
git config user.email alice@example.invalid
cat >safix.toml <<EOF
[project]
name = "deployment"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$(cat "$work/web.pub")"
deploy_to = "web"
[rotation.daily]
every = "1d"
warn = "1h"
[profiles.default.TOKEN]
type = "hex"
held_by = "alice"
shared_with = ["web"]
rotation = "daily"
restart_units = ["$unit"]
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit -qm policy --allow-empty
openssl rand -hex 32 | tr -d '\n' | safix set alice token
updates=false
if [[ $platform == nixos && ${WITH_UPDATES:-} == yes ]]; then
    updates=true
    source "$source_dir/rotation-database.sh"
    sign_installation --machine web
    build_generation before
    BOOT_VM=1 build_generation booted
elif $managed; then
    LOCAL_PROJECT=1 build_generation before
fi
if $managed; then
    activate before
    remote safix host status --json | jq -e --arg file "$(git ls-files ':(glob)**/secrets.yaml')" '
        .installation.entries | keys == [$file]'
else
    case $platform in
        debian | noble | fedora) remote systemctl is-active safix.service ;;
        alpine) remote rc-service safix status ;;
    esac
    safix deploy web
fi
verify() { safix get alice token | remote cmp -s - "$store/token"; }
verify
if ! $updates; then source "$source_dir/rotation-database.sh"; fi
crash changed both
named() { safix rotate --yes --deploy --json alice token; }
refuse() {
    local result=0
    "${1:-named}" >"$work/rejected" 2>"$work/refusal" || result=$?
    if [[ -f $work/retire-called ]]; then
        echo 'The service received a retirement request without a confirmed consumer' >&2
        exit 1
    fi
    if [[ $result == 0 ]]; then
        jq '.result' "$work/rejected" >&2
        remote safix host status --json | jq '.installation | {entries, actions}' >&2
        exit 1
    fi
    grep -F web "$work/rejected" "$work/refusal"
    [[ $(cat "$work/events") == change ]]
    database both
}
if $managed && ! $updates; then
    named | jq -e '.result.waitingForRebuild == ["web"] and (.result.next | contains("rebuild"))'
    build_generation after
    block
    activate after || echo 'The activation reported the failing consumer'
    if [[ $platform == nixos ]]; then
        remote systemctl is-failed client.service
        remote safix host status --json | jq -e --arg unit "$unit" '
            any(.installation.actions[]; .unit == $unit and .result != "succeeded")'
    fi
    refuse
    unblock
    activate after
    if [[ $platform == nixos ]]; then
        remote systemctl restart client.service
    else
        # The failed install saw no launchd label. Restart only after a
        # successful activation has captured the restored job's PID.
        remote launchctl kickstart -kp "system/$unit"
    fi
fi
named | jq -e '.result.action == "resume" and .result.waitingUntil != null'
verify
database both
if $updates; then
    remote safix host status --json | jq -e '.installation.channel == true and .updates.pendingRebuild == []'
    # Move only the test controller's clock. The signed confirmation must not be edited.
    past_deadline() {
        FAKETIME=+2h FAKETIME_DONT_FAKE_MONOTONIC=1 LD_PRELOAD=/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1 \
            "$controller" rotate --yes --deploy --json alice token
    }
else
    age_confirmation
    if $managed; then activate before; else remote safix host rollback; fi
    safix get --previous alice token | remote cmp -s - "$store/token"
    refuse
    jq -e '.confirmation.since == null' "$record"
    if $managed; then
        activate after
    else
        # Retrying a failed deployment before rollback would replace the
        # rollback slot with the same new ciphertext.
        block
        refuse
        unblock
    fi
    rotate
    verify
fi
case $platform in
    alpine | debian | noble | fedora | nixos) source "$source_dir/rotation-reboot.sh" ;;
    macos) source "$source_dir/rotation-faults.sh" ;;
esac
if $updates; then
    past_deadline
else
    age_confirmation
    rotate
fi
database new
[[ ! -f $record && $(cat "$work/events") == $'change\nretire' ]]
if $managed; then check_schedule; fi
