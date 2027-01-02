#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
export SAFIX_SOURCE=$PWD
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
export SAFIX_REVIEW=$work/review
export SAFIX_AGE_KEY_FILE=$work/alice.txt
if [[ $(uname) == Darwin ]]; then
    export PATH=/private/var/db/safix-tools/bin:$PATH
    # A bare runner has not activated nix-darwin's synthetic /run link.
    if [[ ! -e /run ]]; then
        printf 'run\tprivate/var/run\n' | sudo tee -a /etc/synthetic.conf >/dev/null
        sudo /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util -t ||
            echo "apfs.util returned $?; checking the synthetic link" >&2
    fi
    [[ /run -ef /private/var/run ]] || { echo 'nix-darwin synthetic /run is missing' >&2; exit 1; }
fi
cli=$(command -v safix)
cd "$work"
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
age-keygen -o web.txt 2>/dev/null
sudo install -m 600 web.txt /etc/safix-ci.key
mkdir project
cd project
git init -q
git config user.name test
git config user.email test@example.invalid
cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$(age-keygen -y ../web.txt)"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"], format = "age" }
OTHER = { held_by = "alice", shared_with = ["web"], format = "age" }
EOF
if [[ $(uname) == Linux && ${SAFIX_VM:-} != yes ]]; then
    echo 'EARLY = { held_by = "alice", shared_with = ["web"], needed_for = "users", format = "age" }' >>safix.toml
fi
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
mint() { openssl rand -hex 32 | tr -d '\n' | safix set alice "$1"; }
mint token
mint other
if [[ $(uname) == Linux && ${SAFIX_VM:-} != yes ]]; then mint early; fi
sign_installation --machine web
snapshot() {
    git add -A
    git commit --allow-empty -qm review
    mkdir "$SAFIX_REVIEW"
    git archive HEAD | tar -xf - -C "$SAFIX_REVIEW"
}
installer() {
    SAFIX_TARGET=$1 nix build --impure --no-link --print-out-paths -L --file "$SAFIX_SOURCE/.github/host-ci/managed.nix"
}
verify() { safix get alice token | sudo cmp -s - /run/safix/token; }
status() { sudo "$cli" host status --json; }
snapshot
safix bundle web --output ../old
if [[ ${SAFIX_VM:-} == yes ]]; then
    export SAFIX_PREVIOUS=$SAFIX_REVIEW SAFIX_REVIEW=$work/stale
    export SAFIX_CI_KEY=$work/web.txt SAFIX_DELIVERY=$work/rotated
    export SAFIX_ORIGINAL=$work/old
    cp -R . ../rotation
    (cd ../rotation && mint token && safix bundle web --output "$SAFIX_DELIVERY")
    printf '\n[profiles.default.LATER]\nheld_by = "alice"\nshared_with = ["web"]\nformat = "age"\n' >>safix.toml
    git commit -qam 'add a document for the newer system'
    safix fix --yes
    openssl rand -hex 32 | tr -d '\n' | safix --accept-recipients set alice later
    printf '\n[machines.web.templates.env]\ncontent = "TOKEN=<safix:token>"\n' >>safix.toml
    git commit -qam 'change the approved plan independently of the rotation'
    approve sign --machine web
    snapshot
    export SAFIX_CLOSURE=$work/closure
    safix bundle web --output "$SAFIX_CLOSURE"
    export SAFIX_LATER=$work/later SAFIX_BACK=$work/back SAFIX_MEANWHILE=$work/meanwhile
    cp -R ../rotation/secrets/. secrets/
    cp -R ../rotation/state/. state/
    cp -R ../rotation/.safix/statements/. .safix/statements/
    cp -R ../rotation/.safix/ancestors/. .safix/ancestors/
    mint later
    safix bundle web --output "$SAFIX_LATER"
    (cd ../rotation && mint token && SAFIX_REVIEW=$SAFIX_BACK snapshot && safix bundle web --output "$SAFIX_MEANWHILE")
    sudo apt-get install -y acl
    sudo setfacl -m "u:$(id -u):rw" /dev/kvm
    driver=$(installer vm)
    timeout 600 "$driver/bin/nixos-test-driver"
    exit 0
fi
first=$(installer unit)
sudo "$first"
verify
status | jq -e '.installation.channel == true and .updates.pendingRebuild == []'
mint token
if [[ $(uname) == Linux ]]; then mint early; fi
safix bundle web --output ../new
sudo "$cli" host update --from ../new
verify
if [[ $(uname) == Linux ]]; then status | jq -e '.updates.pendingRebuild == ["early (users)"]'; fi
if sudo "$cli" host update --from ../old; then exit 1; fi
verify
sudo "$first"
verify
if [[ $(uname) == Linux ]]; then
    sudo "$(installer activation)"
    verify
    sudo "$(installer manager)"
    verify
fi
