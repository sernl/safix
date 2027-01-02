#!/usr/bin/env bash
# Three independent Alpine installations; on macOS use the runner's own launchd store.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
source_tree=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).outPath')
nixpkgs=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.rev')
work=$(mktemp -d)
mkdir "$work/home" "$work/bundles" "$work/bin"
export HOME=$work/home PATH=$work/bin:/private/var/db/safix-tools/bin:/usr/local/bin:$PATH
unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE
export SAFIX_AGE_KEY_FILE=$work/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE"
ssh-keygen -q -t ed25519 -N '' -f "$work/client"
cat >"$work/bin/ssh" <<EOF
#!/bin/sh
echo started >>"$work/calls"
if test -e "$work/stop-promoted"; then
    touch "$work/hit-promoted"
    while test -e "$work/stop-promoted"; do sleep .05; done
    exit 1
fi
case "\$*" in
    *'host receive'*)
        if test -e "$work/stop-copied"; then
            touch "$work/hit-copied"
            while test -e "$work/stop-copied"; do sleep .05; done
            exit 1
        fi
        if test -e "$work/stop-installed"; then
            /usr/bin/ssh -F "$work/config" "\$@" || exit 1
            touch "$work/hit-installed"
            while test -e "$work/stop-installed"; do sleep .05; done
            exit 1
        fi ;;
esac
if test -e "$work/interrupt"; then kill -INT "\$PPID"; fi
if test -e "$work/foreground"; then
    test "\$(ps -o pgid= -p \$\$)" = "\$(ps -o pgid= -p \$PPID)" || exit 1
    /usr/bin/ssh -G -F "$work/config" "\$@" | grep '^batchmode no\$' >/dev/null || exit 1
    echo 'starting transfer' >&2
    timeout 15 sh -c ': > "\$1"' sh "$work/foreground" || exit 1
fi
if test -p "$work/overlap"; then
    for arg do
        case \$arg in
            root@db) timeout 45 sh -c ': > "\$1"' sh "$work/overlap" || exit 1 ;;
            root@worker) timeout 45 cat "$work/overlap" >/dev/null || exit 1 ;;
        esac
    done
fi
exec /usr/bin/ssh -F "$work/config" "\$@"
EOF
chmod 700 "$work/bin/ssh"
cat >"$work/base" <<EOF
Host *
    HostName 127.0.0.1
    IdentityFile $work/client
    IdentitiesOnly yes
    UserKnownHostsFile $work/known
    GlobalKnownHostsFile /dev/null
EOF
if [[ $(uname) == Linux ]]; then
    names=(web db worker)
    user=root@
    store=/run/safix
    state=/var/lib/safix
    directory=/delivery
    target() { local guest=$1; shift; docker exec -i "$(cat "$work/$guest.id")" "$@"; }
    cleanup() {
        local file
        for file in "$work"/*.id; do docker stop -t 1 "$(cat "$file")" >/dev/null; done
    }
    trap cleanup EXIT
    for name in "${names[@]}"; do
        docker run --rm -id --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
            -p 127.0.0.1::22 --mount "type=bind,src=$work/bundles,dst=/delivery,readonly" \
            --mount type=bind,src=/usr/local/bin/sops,dst=/usr/local/bin/sops,readonly \
            --mount type=bind,src=/usr/local/bin/safix,dst=/usr/local/bin/safix,readonly alpine:latest sh >"$work/$name.id"
        target "$name" apk add --no-cache age openrc openssh diffutils git
        target "$name" sh -eu -c '
            ! command -v nix
            mkdir -m 700 /root/.ssh
            cat >/root/.ssh/authorized_keys
            passwd -d root >/dev/null
            ssh-keygen -A
            /usr/sbin/sshd -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o PermitRootLogin=prohibit-password
        ' <"$work/client.pub"
        endpoint=$(docker port "$(cat "$work/$name.id")" 22/tcp)
        printf 'Host %s\n    Port %s\n' "$name" "${endpoint##*:}" >>"$work/base"
        printf '[127.0.0.1]:%s %s\n' "${endpoint##*:}" "$(target "$name" cat /etc/ssh/ssh_host_ed25519_key.pub)" >>"$work/known"
    done
else
    names=(web)
    user=
    store=/var/run/safix
    state=/var/db/safix
    directory=$work/bundles
    target() { shift; sudo env PATH=/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin "$@"; }
    source .github/host-ci/mac-receiver.sh
    mac_receiver "$work"
    trap 'sudo kill "$(sudo cat "$work/pid")"' EXIT
fi
cp "$work/base" "$work/config"
for name in "${names[@]}"; do
    target "$name" safix host setup "$name" --generate-key --yes
    target "$name" age-keygen -y "$state/identity.txt" >"$work/$name.pub"
done
verify() {
    for name in "${names[@]}"; do safix get alice token | target "$name" cmp -s - "$store/token"; done
}
if [[ ${1:-} == rollout ]]; then
    sudo apt-get install -y pass bubblewrap postgresql libpq-dev python3-psycopg2
    export PATH=$work/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
    target worker sh -c 'cat >/tmp/rotation-pair.sh' <.github/host-ci/rotation-pair.sh
    cron_status=0
    target worker env SAFIX_HOST_CI=disposable sh -s <.github/host-ci/openrc-rotation.sh || cron_status=$?
    (
        mkdir "$work/noop"
        cd "$work/noop"
        git init -q
        git config user.name alice
        git config user.email alice@example.invalid
        cat >safix.toml <<EOF
[project]
name = "noop"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[rotation.daily]
every = "1d"
[profiles.default]
EOF
        for key in ONE TWO THREE; do
            printf '%s = { held_by = "alice", shared_with = ["db","web"], type = "hex", generate = true, rotation = "daily" }\n' "$key" >>safix.toml
        done
        for name in "${names[@]}"; do
            printf '[machines.%s]\nrecipient = "%s"\ndeploy_to = "root@%s"\n' "$name" "$(cat "$work/$name.pub")" "$name" >>safix.toml
        done
        git add safix.toml
        git commit -qm declare
        safix fix --yes
        git add -A
        git commit -qm policy --allow-empty
        cp safix.toml "$work/working"
        cat >>safix.toml <<'EOF'
[profiles.default.BROKEN]
held_by = "alice"
rotation = "daily"
generate.script = 'touch "$out/broken"; exit 42'
generate.runtime_inputs = ["coreutils"]
EOF
        git commit -qam 'Include an independent failing generator'
        if safix rotate --due --deploy --yes 2>"$work/fault"; then exit 1; fi
        cat "$work/fault" >&2
        grep -F broken "$work/fault"
        safix get alice three | target db cmp -s - "$store/three"
        mv "$work/working" safix.toml
        git commit -qam 'Remove the failure'
        safix rotate --due --deploy --yes
        : >"$work/calls"
        safix rotate --due --deploy --yes
        [[ $(wc -l <"$work/calls") == 2 ]]
    )
    source .github/host-ci/rollout.sh
    exit "$cron_status"
fi
refused() {
    if safix deploy --json "$@" >"$work/report"; then exit 1; fi
    jq -e '.ok == false' "$work/report" >/dev/null
}
if [[ $(uname) == Linux ]]; then
    first_failure() { jq -e '.summary == {planned:0, installed:0, failed:1, notAcknowledged:0, notStarted:2, skipped:0}' "$work/report"; }
    failures() {
        # The foreground client can prompt and its first message must arrive before it exits.
        mkfifo "$work/foreground"
        safix deploy web 2>&1 | while IFS= read -r line; do
            if [[ $line == 'web: starting transfer' ]]; then timeout 15 cat "$work/foreground" >/dev/null; fi
        done
        rm "$work/foreground"
        # An existing authenticated master works even when a new login cannot.
        printf 'Host web\n    ControlPath %s/master\n' "$work" | cat - "$work/base" >"$work/config"
        /usr/bin/ssh -F "$work/config" -MNf root@web
        mv "$work/client" "$work/held"
        safix deploy web db --json >"$work/report" && exit 1
        jq -e '.machines[0].status == "installed" and (.machines[1].reason | contains("agent"))' "$work/report"
        /usr/bin/ssh -F "$work/config" -O exit root@web
        mv "$work/held" "$work/client"
        cp "$work/base" "$work/config"
        # A listener with no trusted key must not trigger a replacement first host.
        mv "$work/known" "$work/saved"
        refused web db worker --keep-going
        first_failure
        if safix deploy --status web --json >"$work/status"; then exit 1; fi
        jq -e '.machines[0].status == "unreachable"' "$work/status"
        mv "$work/saved" "$work/known"
        { printf 'command="safix host status --json | head -c 48" '; cat "$work/client.pub"; } |
            target web sh -c 'cat >/root/.ssh/authorized_keys'
        if safix deploy --status web --json >"$work/status"; then exit 1; fi
        jq -e '.machines[0].status == "unknown"' "$work/status"
        target web sh -c 'cat >/root/.ssh/authorized_keys' <"$work/client.pub"
        printf 'Host web\n    Port 1\n' | cat - "$work/base" >"$work/config"
        refused web db worker
        first_failure
        refused web db worker --keep-going
        jq -e '.machines[0].status == "unreachable" and .summary.installed == 2' "$work/report"
        # Route db to a real receiver set up for web. It must refuse the wrong bundle.
        printf 'Host db\n    Port %s\n' "$(docker port "$(cat "$work/web.id")" 22/tcp | cut -d: -f2)" | cat - "$work/base" >"$work/config"
        refused db web worker --keep-going
        first_failure
        refused web db worker --jobs 1
        jq -e '.summary.installed == 1 and .machines[1].status == "failed" and .machines[2].status == "notStarted"' "$work/report"
        refused web db worker --jobs 1 --keep-going
        jq -e '.summary.installed == 2 and .summary.failed == 1' "$work/report"
        # Neither wrapper can start SSH until both have a slot. A refusal must not cancel its peer.
        mkfifo "$work/overlap"
        refused web db worker --jobs 2
        jq -e '.summary.installed == 2 and any(.machines[]; .name == "db" and .status == "failed")' "$work/report"
        rm "$work/overlap"
        cp "$work/base" "$work/config"
        touch "$work/interrupt"
        rc=0
        safix deploy web db worker --keep-going --json >"$work/report" || rc=$?
        [[ $rc == 130 ]]
        jq -e '.summary.installed == 1 and .summary.notStarted == 2' "$work/report"
        rm "$work/interrupt"
        # Lose the reply after a real install. Freeze only this fixture's SSH session.
        { printf '%s ' "command=\"safix host receive && echo \$PPID >/tmp/session && kill -STOP \$PPID\""; cat "$work/client.pub"; } |
            target db sh -c 'cat >/root/.ssh/authorized_keys'
        rc=0
        timeout 100 safix deploy web db worker --jobs 1 >"$work/result" || rc=$?
        [[ $rc == 1 ]]
        target db kill -CONT "$(target db cat /tmp/session)"
        target db sh -c 'cat >/root/.ssh/authorized_keys' <"$work/client.pub"
        grep -F 'db: not acknowledged: check safix host status' "$work/result"
        grep -Fx 'installed: web' "$work/result"
        grep -Fx 'not acknowledged: db' "$work/result"
        grep -Fx 'not started: worker' "$work/result"
        verify
        cp safix.toml "$work/healthy"
        python3 - <<'PY'
from pathlib import Path
path = Path('safix.toml')
path.write_text(path.read_text().replace('TOKEN = {', 'TOKEN = { restart_units = ["unavailable"],'))
PY
        openssl rand -hex 32 | tr -d '\n' | safix set alice token
        before=$(target web safix host status --json)
        refused web db worker --rollback-on-failure --keep-going
        first_failure
        target web safix host status --json | jq -e --argjson old "$before" '
            .lastAttempt.result == "failed" and .installation.entries == $old.installation.entries and
            .installation.generation != $old.installation.generation'
        refused web
        refused web --changed
        if safix deploy --status web --json >"$work/status"; then exit 1; fi
        jq -e '.machines[0].status == "unhealthy"' "$work/status"
        target web safix host status --json | jq -e '.installation.evidence[] | any(.actions[]; .result == "failed")'
        mv "$work/healthy" safix.toml
        safix deploy --tag edge
        verify
    }
fi
for project in toml flake; do
    mkdir "$work/$project"
    cd "$work/$project"
    git init -q
    git config user.name Operator
    git config user.email test@example.invalid
    if [[ $project == toml ]]; then
        cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = [$(printf '"%s",' "${names[@]}")] }
EOF
        for name in "${names[@]}"; do
            cat >>safix.toml <<EOF
[machines.$name]
recipient = "$(cat "$work/$name.pub")"
deploy_to = "$user$name"
tags = ["edge"]
EOF
        done
    else
        cat >flake.nix <<EOF
{
  inputs.nixpkgs.url = "github:nixos/nixpkgs/$nixpkgs";
  inputs.safix = { url = "path:$source_tree"; flake = false; };
  outputs = { self, nixpkgs, safix }: {
    nixosConfigurations.linux = {};
    darwinConfigurations.mac = {};
    systemConfigs.system = {};
    safix.lib = (import (safix + "/lib") { inherit (nixpkgs) lib; }).mkVault {
      root = ./.;
      modules = [ ./signing.nix ./templates.nix { flake.safix = {
        users.alice.recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")";
        users.alice.private.token = {};
        machines = nixpkgs.lib.genAttrs [ "linux" "mac" "system" ] (n: { deployTo = n; });
EOF
        for name in "${names[@]}"; do
            cat >>flake.nix <<EOF
        users.alice.sharedWith.$name.token = {};
EOF
        done
        cat >>flake.nix <<EOF
      }; } ./fleet.nix ];
    };
  };
}
EOF
        echo '{ flake.safix.machines = {' >fleet.nix
        for name in "${names[@]}"; do
            printf '%s = { recipient = "%s"; deployTo = "%s"; tags = [ "edge" ]; };\n' "$name" "$(cat "$work/$name.pub")" "$user$name" >>fleet.nix
        done
        echo '}; }' >>fleet.nix
        echo '{}' >signing.nix
        echo '{}' >templates.nix
        git add .
        nix flake lock
    fi
    git add .
    git commit -qm declare
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    openssl rand -hex 32 | tr -d '\n' | safix set alice token
    : >"$work/calls"
    if safix deploy web --to 'admin@-bad'; then exit 1; fi
    safix deploy --all --dry-run --json >"$work/preview"
    if [[ $project == flake ]]; then jq -e '.summary.skipped == 3' "$work/preview"; fi
    [[ ! -s $work/calls ]]
    if [[ $(uname) == Linux && $project == toml ]]; then
        stem=safix-0.10.1-x86_64-unknown-linux-musl
        curl -fsSL --proto '=https' -o "$work/release.tar.gz" \
            "https://github.com/sernl/safix/releases/download/v0.10.1/$stem.tar.gz"
        printf '503079b1ff868ada836f9da2886911f5235e8121b009733f39c2955b56ed1e58  %s\n' "$work/release.tar.gz" | sha256sum -c -
        tar -xzf "$work/release.tar.gz" -C "$work" "$stem/safix"
        docker cp "$work/$stem/safix" "$(cat "$work/web.id"):/usr/local/bin/released"
        target web chmod 755 /usr/local/bin/released
        target web released --version | grep -Fx 'safix 0.10.1'
        target web safix host remove --yes
        target web released host setup web --generate-key --yes
        { printf 'command="released host receive" '; cat "$work/client.pub"; } |
            target web sh -c 'cat >/root/.ssh/authorized_keys'
        safix deploy web
        safix get alice token | target web cmp -s - "$store/token"
        target web sh -c 'cat >/root/.ssh/authorized_keys' <"$work/client.pub"
        if safix deploy --status web --json >"$work/status"; then exit 1; fi
        jq -e '.machines[0].status == "unknown"' "$work/status"
    fi
    safix deploy --tag edge --json | jq -e --argjson n "${#names[@]}" '.ok and .summary.installed == $n'
    verify
    if [[ $(uname) == Linux ]]; then mkfifo "$work/overlap"; fi
    safix deploy --status --tag edge --json | jq -e --argjson n "${#names[@]}" '.schema == "deploy-status/1" and ([.machines[] | select(.status == "current")] | length) == $n'
    rm -f "$work/overlap"
    safix deploy --changed --tag edge --json | jq -e '.ok and .summary.installed == 0 and any(.machines[]; .reason == "current")'
    openssl rand -hex 32 | tr -d '\n' | safix set alice token
    if safix deploy --status web --json >"$work/behind"; then exit 1; fi
    jq -e '.machines[0].status == "behind"' "$work/behind"
    safix deploy --changed --tag edge --json | jq -e --argjson n "${#names[@]}" '.summary.installed == $n'
    verify
    if [[ $(uname) == Linux && $project == toml ]]; then failures; fi
    safix fix --yes
    git add -A
    git commit -qm recipients --allow-empty
    export SAFIX_SIGNING_KEY=$work/$project.signer
    ssh-keygen -t ed25519 -q -N '' -f "$SAFIX_SIGNING_KEY"
    if [[ $project == toml ]]; then
        sed "/^\[users.alice\]/a\\
signing_key = \"$(cat "$SAFIX_SIGNING_KEY.pub")\"
" safix.toml >"$work/decl"
        mv "$work/decl" safix.toml
        printf '\n[signing]\nrequired = true\n' >>safix.toml
    else
        printf '{ flake.safix.signing.required = true; flake.safix.users.alice.signingKey = "%s"; }\n' "$(cat "$SAFIX_SIGNING_KEY.pub")" >signing.nix
    fi
    git commit -qam signing
    printf 'yes\n' | safix sign --adopt
    roster=$(shasum -a 256 .safix/roster | cut -d ' ' -f1)
    if safix bundle --all --output "$work/unapproved" </dev/null; then exit 1; fi
    for name in "${names[@]}"; do
        approve sign --machine "$name"
        safix bundle "$name" --output "$work/bundles/$project-$name"
        target "$name" safix host trust --from "$directory/$project-$name" --trusted-roster "$roster"
    done
    (
        unset SAFIX_SIGNING_KEY SAFIX_AGE_KEY_FILE
        safix bundle --all --output "$work/published-$project" </dev/null
        for name in "${names[@]}"; do
            diff -qr "$work/bundles/$project-$name" "$work/published-$project/$name"
        done
        [[ $(find "$work/published-$project" -mindepth 1 -maxdepth 1 | wc -l) -eq ${#names[@]} ]]
    )
    : >"$work/calls"
    if [[ $project == toml ]]; then
        cp safix.toml "$work/original"
        sed 's/@web"/@other"/;s/deploy_to = "web"/deploy_to = "other"/' "$work/original" >safix.toml
        if safix deploy web --dry-run --json >"$work/report"; then exit 1; fi
        jq -e '.code == "safix::signing_refused"' "$work/report"
        mv "$work/original" safix.toml
    fi
    # The final plan is unauthentic. A valid first machine must not receive anything.
    last=$(git diff-tree --no-commit-id --name-only -r HEAD -- .safix/plans)
    cp "$last" "$work/approved"
    printf 'invalid' >"$last"
    if safix deploy "${names[@]}" --json >"$work/report"; then exit 1; fi
    jq -e '.code == "safix::signing_refused"' "$work/report"
    mv "$work/approved" "$last"
    [[ ! -s $work/calls ]]
    if [[ $project == toml ]]; then
        for name in "${names[@]}"; do printf '\n[machines.%s.templates.env]\ncontent = "TOKEN=<safix:token>"\n' "$name" >>safix.toml; done
    else
        printf '{\n' >templates.nix
        for name in "${names[@]}"; do printf 'flake.safix.machines.%s.templates.env.content = "TOKEN=<safix:token>";\n' "$name" >>templates.nix; done
        echo '}' >>templates.nix
    fi
    git commit -qam templates
    : >"$work/calls"
    safix deploy --all --dry-run --json | jq -e 'all(.machines[] | select(.status == "planned"); .needsApproval and (.changes | contains("env")))'
    if safix deploy --all </dev/null; then exit 1; fi
    [[ ! -s $work/calls ]]
    approve deploy --all
    verify
    for name in "${names[@]}"; do
        { printf 'TOKEN='; safix get alice token; } | target "$name" cmp -s - "$store/env"
        target "$name" safix host remove --yes
        if [[ $project == toml ]]; then
            target "$name" safix host setup "$name" --generate-key --yes
            target "$name" age-keygen -y "$state/identity.txt" >"$work/$name.pub"
        fi
    done
done
