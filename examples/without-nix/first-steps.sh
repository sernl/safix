#!/usr/bin/env bash
# The child shell reads the variable, not the shell starting safix.
# shellcheck disable=SC2016
set -euo pipefail
set +x

work=$(pwd -P)
mkdir alice bob project
export HOME="$work/alice"
unset XDG_CONFIG_HOME
export GIT_CONFIG_NOSYSTEM=1
export GIT_PAGER=cat
git config --global user.name alice
git config --global user.email alice@example.com
cd project
# --8<-- [start:init]
git init
safix init --user alice
# --8<-- [end:init]

export HOME="$work/bob"
cd "$HOME"
{
# --8<-- [start:recipient]
safix keygen --kind age
# --8<-- [end:recipient]
} 2>&1 | sed -n 's/^Public recipient: //p' >"$work/recipient"
export HOME="$work/alice"
cd "$work/project"
recipient=$(cat "$work/recipient")
[[ $recipient == age1* ]]

cat >>safix.toml <<EOF
# --8<-- [start:grant]
API_TOKEN = { carried_by = ["alice", "bob"], shared = true }

[users.bob]
recipient = "$recipient"
# --8<-- [end:grant]
EOF
# --8<-- [start:policy]
safix fix
git commit -m 'Share API_TOKEN with Bob' -- safix.toml .sops.yaml
# --8<-- [end:policy]
# --8<-- [start:store]
safix set alice api_token
# --8<-- [end:store]
# --8<-- [start:use]
safix run --only api_token alice -- sh -c 'test -n "$API_TOKEN" && echo ready'
# --8<-- [end:use]
# --8<-- [start:history]
git log -1 --stat
# --8<-- [end:history]
test -z "$(git status --porcelain)"
export HOME="$work/bob"
git clone -q --no-local . "$HOME/project"
cd "$HOME/project"
# --8<-- [start:read]
safix run --only api_token bob -- sh -c 'test -n "$API_TOKEN" && echo ready'
# --8<-- [end:read]
safix run --only api_token bob -- sh -c 'printf %s "$API_TOKEN"' | cmp - <(printf %s "${walk_value:?}")
