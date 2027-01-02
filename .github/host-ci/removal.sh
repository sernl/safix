#!/usr/bin/env bash
# Run with the release binary and only the distribution's programs on PATH.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
# shellcheck source=sign.sh
source "$(dirname "$0")/sign.sh"
if command -v nix; then exit 1; fi
umask 077
base=$(mktemp -d "${TMPDIR:-/tmp}/removal.XXXXXXXX")
if [[ $(uname) == Darwin ]]; then
    device=$(hdiutil attach -nomount ram://65536)
    device=${device%% *}
    diskutil erasevolume HFS+ "safix-$$" "$device" >/dev/null
    trap 'hdiutil detach "$device"' EXIT
    keys=/Volumes/safix-$$
else
    keys=$(mktemp -d /dev/shm/identity.XXXXXX)
fi
export HOME=$base SOPS_AGE_KEY_FILE=$keys/alice SAFIX_SIGNING_KEY=$keys/sign
export GIT_CONFIG_NOSYSTEM=1
cd "$base"
git config --global user.name alice
git config --global user.email alice@example.org
for person in alice bob; do age-keygen -o "$keys/$person" 2>/dev/null; done
ssh-keygen -q -t ed25519 -N '' -f "$keys/sign"
mkdir tools
for program in safix age-keygen age git sops ssh-keygen; do ln -s "$(command -v "$program")" "tools/$program"; done

missing() {
    local program=$1 before
    before=$(git rev-parse HEAD)
    mv "$base/tools/$program" "$base/held"
    if PATH="$base/tools" safix removeuser bob --yes 2>"$base/error"; then exit 1; fi
    mv "$base/held" "$base/tools/$program"
    grep -F "$program" "$base/error"
    grep -F 'install' "$base/error"
    [[ $before == "$(git rev-parse HEAD)" && -z $(git status --porcelain) ]]
}

exercise() (
    kind=$1
    echo "Testing $kind"
    git init -q "$kind"
    cd "$kind"
    printf '[project]\nname="example"\nrevision="1.0"\n' >safix.toml
    git add safix.toml
    git commit -qm project
    for person in alice bob; do safix adduser "$person" "$(age-keygen -y "$keys/$person")" --yes; done
    store=secrets
    if [[ $kind == vault ]]; then
        git init -q ../origin
        echo '.sops-vault-rules.yaml' >../origin/.gitignore
        git -C ../origin add .gitignore
        git -C ../origin commit -qm init
        git -c protocol.file.allow=always submodule add -q ../origin vault
        printf '[vault]\nroot="vault"\nnaming_key="%064d"\n' 1 >>safix.toml
        store=vault
    fi
    if [[ $kind == signed ]]; then
        python3 - "$keys/sign.pub" <<'PY'
import pathlib, sys
source = pathlib.Path('safix.toml')
key = pathlib.Path(sys.argv[1]).read_text().strip()
source.write_text(source.read_text().replace('[users.alice]', f'[users.alice]\nsigning_key="{key}"') + '\n[signing]\nrequired=true\n')
PY
    fi
    cat >>safix.toml <<'EOF'
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["bob"], type = "hex", generate = { bytes = 32 } }
EOF
    if [[ $kind == shared ]]; then
        echo 'RAW = { held_by = "alice", shared_with = ["bob"], format = "age" }' >>safix.toml
    fi
    git add -A
    git commit -qm declarations
    if [[ $kind == signed ]]; then printf 'yes\n' | safix sign --adopt; fi
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    safix --accept-recipients generate alice token
    if [[ $kind == shared ]]; then
        head -c 24 /dev/urandom | base64 | safix set alice raw
        missing age
        missing git
        missing age-keygen
        missing sops
    fi
    find "$store" -name '*.yaml' ! -name '.sops-vault-rules.yaml' >"$base/files"
    test -s "$base/files"
    while read -r file; do SOPS_AGE_KEY_FILE=$keys/bob sops decrypt "$file" >/dev/null; done <"$base/files"
    if [[ $kind == signed ]]; then
        missing ssh-keygen
        approve removeuser bob --yes
    else
        safix removeuser bob --yes
    fi
    if safix check >"$base/check" 2>&1; then exit 1; fi
    grep -F exposed "$base/check"
    safix rotate --exposed --yes
    if [[ $kind == shared ]]; then
        head -c 24 /dev/urandom | base64 | safix set alice raw
        if safix check >"$base/check" 2>&1; then exit 1; fi
        grep -F 'Recipient roster cannot be audited' "$base/check"
        if grep -F exposed "$base/check"; then exit 1; fi
        raw=$(find secrets -name '*.age')
        age -d -i "$keys/alice" "$raw" >/dev/null
        if age -d -i "$keys/bob" "$raw" >/dev/null 2>&1; then exit 1; fi
    else
        safix check
    fi
    find "$store" -name '*.yaml' ! -name '.sops-vault-rules.yaml' >"$base/files"
    test -s "$base/files"
    while read -r file; do
        sops decrypt "$file" >/dev/null
        if SOPS_AGE_KEY_FILE=$keys/bob sops decrypt "$file" >/dev/null 2>&1; then exit 1; fi
    done <"$base/files"
    echo "$kind: only the remaining key opens the replacements"
)
for kind in shared signed vault; do exercise "$kind"; done
