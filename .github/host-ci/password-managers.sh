#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/safix-client.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export HOME=$work OP_CONFIG_DIR=$work/op BITWARDENCLI_APPDATA_DIR=$work/bw
export XDG_CONFIG_HOME=$work/config XDG_DATA_HOME=$work/data
export SAFIX_ERROR_FORMAT=plain
mkdir "$work/project"
cd "$work/project"
git init -q
git config user.name alice
git config user.email alice@example.org
recipient=$(age-keygen 2>/dev/null | age-keygen -y)
cat >safix.toml <<EOF
[project]
name = "native"
revision = "1.0"
[users.alice]
recipient = "$recipient"
[profiles.default]
TOKEN = { held_by = "alice" }
[bitwarden.mappings.token]
mode = "two-way"
safix = { user = "alice", name = "token" }
bitwarden = { item = "token" }
[onepassword.mappings.token]
mode = "two-way"
safix = { user = "alice", name = "token" }
onepassword = { vault = "Fixture", item = "token" }
EOF
git add safix.toml
git commit -qm declare
head=$(git rev-parse HEAD)
refusal() {
  if safix "$1" "$2" </dev/null >"$work/result" 2>&1; then
    echo "accepted $1 $2 without a session" >&2
    exit 1
  fi
  grep -Fq "$3" "$work/result" || { echo "$1 $2: expected '$3'" >&2; exit 1; }
  [[ $(git rev-parse HEAD) == "$head" && -z $(git status --porcelain) ]]
}
echo "bw $(bw --version); op $(op --version)"
for action in audit sync; do
  SAFIX_OP=$work/absent refusal "$action" 1password 'could not run'
  SAFIX_BW=$work/absent refusal "$action" bitwarden 'could not run'
  refusal "$action" 1password 'the 1Password command would not answer'
  refusal "$action" bitwarden 'not logged in'
done
echo 'Both missing and signed-out clients refused without changing the project.'
