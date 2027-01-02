#!/usr/bin/env bash
# Only disposable hosted runners: install real boot services and use an isolated sshd.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
source .github/host-ci/signed.sh
work=$(mktemp -d)
cd "$work"
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
machine() { sudo "$(command -v safix)" host "$@"; }
cp "$(command -v safix)" "$work/safix"
unsafe_setup() {
    local name=$1 refusal
    shift
    if refusal=$(sudo "$@" host setup web --yes 2>&1); then exit 1; fi
    printf '%s\n' "$refusal"
    printf '%s\n' "${refusal//│/ }" | tr -s '[:space:]' ' ' | grep -F "not a root-controlled path for $name;" >/dev/null
}
unsafe_setup safix "$work/safix"
mkdir -p brew/bin brew/Cellar/sops
cp "$(command -v sops)" brew/Cellar/sops/sops
ln -s ../Cellar/sops/sops brew/bin/sops
unsafe_setup sops env PATH="$work/brew/bin:$PATH" "$(command -v safix)"
unset SAFIX_REPO_ROOT SAFIX_AGE_KEY_FILE SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE
if command -v nix; then exit 1; fi
if [[ $(uname) == Darwin ]]; then
    state=/var/db/safix
    store=/var/run/safix
    unit=/Library/LaunchDaemons/org.safix.install.plist
    account=$(id -un)
    vol=/private/var/run/safix-user-$(id -u)
    if safix host setup alice --user --yes; then exit 1; fi
    if sudo "$work/safix" host setup --user-store "$account" --yes; then exit 1; fi
    machine setup --user-store "$account" --yes
    [[ $(stat -f '%u:%OLp' "$vol") == "$(id -u):700" ]]
    safix host setup alice --user --yes
    agent="gui/$(id -u)/org.safix.install"
    for _ in {1..30}; do
        launchctl print "$agent" | grep -F 'last exit code = 0' && break
        sleep 1
    done
    launchctl print "$agent" | grep -F 'last exit code = 0'
    safix host remove --user --yes
    machine remove --user-store "$account" --yes
    [[ ! -d $vol ]]
else
    state=/var/lib/safix
    store=/run/safix
    unit=/etc/systemd/system/safix.service
fi
inventory() {
    sudo find /var/lib /etc/systemd/system /run -xdev -maxdepth 2 -name '*safix*' -print | LC_ALL=C sort
}
if [[ $(uname) == Linux ]]; then inventory >"$work/before"; fi
if [[ $(uname) == Linux ]]; then
    machine setup web --generate-key --yes
    sudo systemctl disable safix.service
    sudo rm "$unit"
    printf 'partial' | sudo tee "$unit.safix-pending" >/dev/null
    machine remove --yes
    sudo test ! -e "$state/setup.json"
    sudo test ! -e "$unit.safix-pending"
    machine setup web --generate-key --yes
    sudo systemctl disable safix.service
    machine remove --yes
    sudo test ! -e "$unit"
fi
machine setup web --generate-key --yes
recipient=$(sudo "$(command -v age-keygen)" -y "$state/identity.txt")
export SAFIX_AGE_KEY_FILE=$work/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE"
mkdir repo
cd repo
git init -q
git config user.name 'Delivery test'
git config user.email test@example.invalid
cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$recipient"
installer.keep_generations = 0
templates.env = { content = "TOKEN=<safix:token>" }
templates.copy = { content = "TOKEN=<safix:token>", delivery = "copy" }
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"] }
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
mint() { openssl rand -hex 32 | tr -d '\n' | safix set alice token; }
verify() {
    safix get alice token | sudo cmp - "$store/token"
    {
        printf 'TOKEN='
        safix get alice token
    } | sudo cmp - "$store/env"
    {
        printf 'TOKEN='
        safix get alice token
    } | sudo cmp - "$store.d/copy/copy"
}
mint
safix bundle web --output "$work/first"
cp "$work/first/bundle.json" "$work/header"
machine update --from "$work/first"
report=$(machine status --json)
generation=$(jq -er '.installation.generation' <<<"$report")
digest=$(jq -er '.secrets[0].sopsFile' "$work/first/manifest.json")
jq -e --arg digest "$digest" '
    .schema == "host-status/1" and .machine == "web" and .ok and
    .installation.installed_at > 0 and .installation.actions == [] and
    (.installation.entries | to_entries | any(.value == $digest and (.key | endswith(".yaml"))))
' <<<"$report"
original=$(sudo readlink "$store")
touch "$work/first/untracked"
if machine update --from "$work/first"; then exit 1; fi
machine status --json | jq -e --arg id "$generation" '.installation.generation == $id and .lastAttempt.result == "failed"'
rm "$work/first/untracked"
sed 's/"web"/"another"/g' "$work/header" >"$work/first/bundle.json"
if machine update --from "$work/first"; then exit 1; fi
sed 's/"version": 1/"version": 99/' "$work/header" >"$work/first/bundle.json"
if machine update --from "$work/first"; then exit 1; fi
cp "$work/header" "$work/first/bundle.json"
verify
if printf 'short' | machine receive; then exit 1; fi
verify
cp "$work/first/manifest.json" "$work/manifest"
printf ' ' >>"$work/first/manifest.json"
if machine update --from "$work/first"; then exit 1; fi
cp "$work/manifest" "$work/first/manifest.json"
verify
sudo mv "$state/identity.txt" "$state/original"
sudo "$(command -v age-keygen)" -o "$state/identity.txt"
if machine update --from "$work/first"; then exit 1; fi
sudo mv "$state/original" "$state/identity.txt"
verify
if machine update --from "$PWD"; then exit 1; fi
verify
if [[ $(uname) == Linux ]]; then
    if sudo flock -x "$state" safix host update --from "$work/first"; then exit 1; fi
    verify
    sudo cp "$state/index.json" "$work/index"
    sudo unshare --mount bash -eu -c '
        mount -t tmpfs -o size=2M,mode=0700 tmpfs /mnt
        cp -a "$1"/. /mnt/
        mount --bind /mnt "$1"
        dd if=/dev/zero of=/mnt/fill bs=1M count=3 2>/dev/null && exit 1
        if safix host update --from "$2"; then exit 1; fi
        cmp "$1/index.json" "$3"
    ' _ "$state" "$work/first" "$work/index"
    verify
    trusted=/root/safix-ci-checkout
    git config core.fsmonitor "$trusted/trap"
    printf '#!/bin/sh\ntouch /root/safix-ran-git\n' >./trap
    chmod +x trap
    printf 'throw "not a flake"\n' >flake.nix
    sudo cp -R . "$trusted"
    machine update --from "$trusted"
    sudo test ! -e /root/safix-ran-git
    sudo chmod g+w "$trusted/safix.toml"
    if machine update --from "$trusted"; then exit 1; fi
    sudo mv "$trusted/safix.toml" /root/safix-external
    sudo ln -s /root/safix-external "$trusted/safix.toml"
    if machine update --from "$trusted"; then exit 1; fi
    git config --unset core.fsmonitor
    rm trap flake.nix
fi
if [[ $(uname) == Darwin ]]; then
    sudo launchctl bootout system/org.safix.install
    sudo launchctl bootstrap system "$unit"
    for _ in {1..30}; do
        sudo launchctl print system/org.safix.install | grep -F 'last exit code = 0' && break
        sleep 1
    done
    sudo launchctl print system/org.safix.install | grep -F 'last exit code = 0'
    verify
    mint
    safix bundle web --output "$work/second"
    machine update --from "$work/second"
else
    sudo systemctl restart safix.service
    sudo systemctl is-active safix.service
    verify
    printf '%s\n' 'EARLY = { held_by = "alice", shared_with = ["web"], needed_for = "users", format = "age" }' >>safix.toml
    git commit -qam early
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    openssl rand -hex 32 | tr -d '\n' | safix set alice early
    safix bundle web --output "$work/early"
    machine update --from "$work/early"
    safix get alice early | sudo cmp - /run/safix-for-users/early
    mkdir "$work/failed"
    cp -R . "$work/failed/"
    (
        cd "$work/failed"
        openssl rand -hex 32 | tr -d '\n' | safix set alice early
        printf '%s\n' '[machines.web.templates.blocked]' 'content = "<safix:token>"' 'path = "/proc/safix-ci-denied"' >>safix.toml
        git commit -qam blocked
        safix bundle web --output "$work/blocked"
    )
    if machine update --from "$work/blocked" 2>"$work/diagnostic"; then exit 1; fi
    grep -F 'Restored the previous deployment' "$work/diagnostic"
    safix get alice early | sudo cmp - /run/safix-for-users/early
    verify
    sudo install -d -m 755 /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f "$work/host"
    ssh-keygen -q -t ed25519 -N '' -f "$work/client"
    sudo install -m 644 "$work/client.pub" /run/sshd/safix-authorized
    sudo /usr/sbin/sshd -f /dev/null -h "$work/host" -o AuthorizedKeysFile=/run/sshd/safix-authorized -o UsePAM=yes -o KbdInteractiveAuthentication=no -o ListenAddress=127.0.0.1 -p 2322 -o "PidFile=$work/pid" -o PasswordAuthentication=no
    printf 'Host safix-loop\n HostName 127.0.0.1\n User %s\n Port 2322\n IdentityFile %s/client\n UserKnownHostsFile %s/known\n IdentitiesOnly yes\n' "$(id -un)" "$work" "$work" >"$work/config"
    printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/config" "$@"\n' "$work" >"$work/ssh"
    chmod 700 "$work/ssh"
    printf '[127.0.0.1]:2322 %s\n' "$(cat "$work/host.pub")" >"$work/known"
    mint
    PATH="$work:$PATH" safix deploy web --to safix-loop
fi
verify
sudo test -s "$original/token"
if safix get alice token | sudo cmp -s - "$original/token"; then exit 1; fi
machine rollback
if safix get alice token | sudo cmp -s - "$store/token"; then exit 1; fi
machine rollback
verify
if [[ $(uname) == Linux ]]; then
    sudo cp "$state/index.json" "$work/selected"
    machine rollback
    sudo mv "$state/index.json" "$state/next.json"
    sudo cp "$work/selected" "$state/index.json"
    machine boot
    sudo test ! -e "$state/next.json"
    verify
    rc=0
    sudo journalctl -u safix.service --no-pager | grep -F -f <(safix get alice token) >/dev/null || rc=$?
    [[ $rc == 1 ]]
    rc=0
    safix get alice token | sudo grep -rFl -f - "$state" /root/safix-ci-checkout /etc/systemd/system "$work" || rc=$?
    [[ $rc == 1 ]]
fi
signed_lifecycle "$work" "$state" "$store"
sudo cp "$unit" "$work/service-backup"
printf '\n' | sudo tee -a "$unit" >/dev/null
machine boot
verify
if machine update --from "$work/first"; then exit 1; fi
if machine remove --yes; then exit 1; fi
sudo cp "$work/service-backup" "$unit"
sudo sh -c 'printf "{" >"$1/journal.tmp"' _ "$state"
machine boot
verify
if [[ $(uname) == Linux ]]; then sudo systemctl disable safix.service; fi
sudo rm "$unit"
machine remove --yes
sudo test -f "$state/identity.txt"
[[ ! -e $unit && ! -L $store ]]
sudo test ! -e "$store.d/copy/copy"
sudo test ! -e "$original"
if [[ $(uname) == Linux ]]; then
    sudo rm /run/sshd/safix-authorized
    inventory >"$work/after"
    diff -u "$work/before" "$work/after" || [[ $(comm -13 "$work/before" "$work/after") == "$state" ]]
    [[ $(sudo find "$state" -mindepth 1 -print) == "$state/identity.txt" ]]
fi
