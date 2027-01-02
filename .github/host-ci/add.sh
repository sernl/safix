#!/usr/bin/env bash
# Run with the release binary and distribution tools only.
set -euo pipefail
if command -v nix >/dev/null; then
    echo 'Run this check without Nix on PATH.' >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export HOME=$work SAFIX_AGE_KEY_FILE=$work/alice SOPS_AGE_KEY_FILE=$work/alice
age-keygen -o "$work/alice" 2>/dev/null
age-keygen -o "$work/bob" 2>/dev/null
git init -q "$work/demo"
cd "$work/demo"
git config user.name alice
git config user.email alice@example.invalid
safix init --user alice --recipient "$(age-keygen -y "$work/alice")" --yes
safix adduser bob "$(age-keygen -y "$work/bob")" --yes
cat >>safix.toml <<'EOF'

[rotation.weekly]
every = "7d"
EOF
git commit -qam 'Declare a weekly policy'
head -c 24 /dev/urandom | base64 | tr -d '\n' | safix add alice API_TOKEN --share-with bob
test "$(safix get alice api_token | wc -c)" -eq 32
safix add alice session --type hex --option bytes=13 --share-with bob --rotation weekly --description 'Session key'
read_as_bob() {
    SAFIX_AGE_KEY_FILE=$work/bob SOPS_AGE_KEY_FILE=$work/bob safix get bob session
}
test "$(read_as_bob | wc -c)" -eq 26
before=$(git rev-parse HEAD)
safix rotate alice session --yes
test "$(git rev-parse HEAD^)" = "$before"
test "$(read_as_bob | wc -c)" -eq 26
safix add alice identity --type age_identity --option hybrid=false --public recipient
safix get alice identity | age-keygen -y | grep -q '^age1'
safix add alice later --no-value
before=$(git rev-parse HEAD)
if safix add alice later --type hex; then exit 1; fi
if SAFIX_SOPS=$work/missing-sops safix add alice missing </dev/null 2> "$work/reason"; then exit 1; fi
grep -q 'missing-sops' "$work/reason"
if SAFIX_AGE_KEYGEN=$work/missing-age-keygen safix add alice another --type age_identity; then exit 1; fi
test "$(git rev-parse HEAD)" = "$before"
test -z "$(git status --porcelain)"
