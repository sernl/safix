#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if command -v ssh-to-age || command -v nix; then exit 1; fi
work=$(mktemp -d)
export SAFIX_AGE_KEY_FILE=$work/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE"
for algorithm in ed25519 rsa; do
    echo "::group::SSH $algorithm via age and SOPS"
    mkdir "$work/$algorithm"
    cd "$work/$algorithm"
    key=/run/safix-ci-$algorithm
    sudo ssh-keygen -q -N '' -t "$algorithm" -b 3072 -f "$key"
    git init -q
    git config user.email host@example.invalid
    git config user.name test
    cat >safix.toml <<EOF
[project]
name = "direct"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$(cut -d ' ' -f 1,2 "$key.pub")"
identity.ssh_key_paths = ["$key"]
[profiles.default]
SESSION = { held_by = "alice", shared_with = ["web"] }
DIRECT = { held_by = "alice", shared_with = ["web"], format = "age" }
EOF
    git add safix.toml
    git commit -qm declare
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    for name in session direct; do
        openssl rand -hex 32 | tr -d '\n' | safix set alice "$name"
    done
    bundle=$work/$algorithm-bundle
    safix bundle web --output "$bundle"
    sudo safix host setup web --from "$bundle" --yes
    sudo safix host update --from "$bundle"
    sudo systemctl restart safix.service
    for name in session direct; do safix get alice "$name" | sudo cmp - "/run/safix/$name"; done
    sudo mv "$key" "$key.before"
    sudo mv "$key.pub" "$key.pub.before"
    sudo ssh-keygen -q -N '' -t "$algorithm" -b 3072 -f "$key"
    if sudo safix host update --from "$bundle"; then exit 1; fi
    for name in session direct; do safix get alice "$name" | sudo cmp - "/run/safix/$name"; done
    sudo safix host remove --yes
    sudo rm "$key" "$key.before" "$key.pub" "$key.pub.before"
    echo '::endgroup::'
done
