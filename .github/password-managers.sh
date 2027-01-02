#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0

fail() { printf '::error::%s\n' "$1" >&2; exit 1; }
missing() { fail "Set $1 in the protected password-manager-tests environment before running this service."; }

if [[ $1 == build ]]; then
  suite=$(nix build --no-link --print-out-paths --impure --expr '
    let f = builtins.getFlake (toString ./.); in
    import ./modules/flake/checks/bitwarden-vaultwarden/suite.nix {
      pkgs = f.inputs.nixpkgs.legacyPackages.x86_64-linux;
      integration = f.checks.x86_64-linux.safix-integration;
    }')
  nix-store --query --requisites "$suite" | xargs nix-store --export | zstd -T0 -o tests.zst
  exit 0
fi

[[ $GITHUB_RUN_ID =~ ^[0-9]+$ && $GITHUB_RUN_ATTEMPT =~ ^[0-9]+$ ]] || fail 'Invalid run identity.'
root=/dev/shm/safix-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT
case "$SERVICE" in
  bitwarden) package=bitwarden-cli; client=bw; driver=bitwarden ;;
  1password) package=_1password-cli; client=op; driver=onepassword_path ;;
  *) fail 'Unknown service.' ;;
esac

if [[ $1 == prepare ]]; then
  sudo swapoff -a
  [[ $(stat -f -c %T /dev/shm) == tmpfs ]] || fail 'No memory-backed client home.'
  mkdir -m700 "$root"
  zstd -dc tests.zst | sudo "$(command -v nix-store)" --import > "$root/paths"
  while IFS= read -r path; do
    if [[ -f $path/setup && -x $path/bin/bitwarden ]]; then ln -s "$path" "$root/suite"; fi
  done < "$root/paths"
  test -f "$root/suite/setup"
  nix build --out-link "$root/client" --impure --expr "
    let f = builtins.getFlake (toString ./.); in
    (import f.inputs.nixpkgs { system = builtins.currentSystem; config.allowUnfree = true; }).$package"
  exit 0
fi

export HOME=$root TMPDIR=$root BITWARDENCLI_APPDATA_DIR=$root/bw OP_CONFIG_DIR=$root/op
export SAFIX_BW=$root/client/bin/bw SAFIX_OP=$root/client/bin/op
if [[ $1 == discard ]]; then
  result=0
  if [[ $client == bw && -f $root/logged-in ]]; then
    "$SAFIX_BW" --nointeraction logout >/dev/null 2>&1 || result=1
  fi
  rm -rf -- "$root"
  exit "$result"
fi

if [[ $1 == login ]]; then
  [[ -n ${BW_CLIENTID:-} ]] || missing BW_CLIENTID
  [[ -n ${BW_CLIENTSECRET:-} ]] || missing BW_CLIENTSECRET
  [[ ${HAS_MASTER_PASSWORD:-} == true ]] || missing BW_MASTER_PASSWORD
  [[ $BW_CLIENTID == user.* ]] || fail 'Use a personal Bitwarden API key.'
  "$SAFIX_BW" --nointeraction login --apikey >/dev/null 2>&1 || fail 'Bitwarden API login failed.'
  unset BW_CLIENTID BW_CLIENTSECRET
  : > "$root/logged-in"
  exit 0
fi

[[ $1 == test ]] || fail 'Unknown operation.'
if [[ $client == bw ]]; then
  [[ -n ${BW_MASTER_PASSWORD:-} ]] || missing BW_MASTER_PASSWORD
  export -n BW_MASTER_PASSWORD
  session=$(printf '%s\n' "$BW_MASTER_PASSWORD" | "$SAFIX_BW" --nointeraction --raw unlock --passwordfile /dev/stdin 2>/dev/null) || fail 'Bitwarden unlock failed.'
  unset BW_MASTER_PASSWORD
  [[ $session =~ ^[A-Za-z0-9+/=]+$ ]] || fail 'Invalid Bitwarden session.'
  printf '::add-mask::%s\n' "$session"
else
  [[ -n ${OP_SERVICE_ACCOUNT_TOKEN:-} ]] || missing OP_SERVICE_ACCOUNT_TOKEN
  export -n OP_SERVICE_ACCOUNT_TOKEN
fi
# shellcheck source=/dev/null
source "$root/suite/setup"
"$root/client/bin/$client" --version
bw() { BW_SESSION=$session "$SAFIX_BW" --nointeraction "$@" 2>/dev/null; }
op() { OP_SERVICE_ACCOUNT_TOKEN=$OP_SERVICE_ACCOUNT_TOKEN "$SAFIX_OP" "$@" 2>/dev/null; }

# Only names and identifiers cross these pipes. No client output reaches a log.
inventory() {
  if [[ $client == bw ]]; then
    bw sync >/dev/null || return 1
    bw list items | jq -ce 'if type == "array" then map({id, title:.name}) else error("inventory") end'
  else
    op item list --include-archive --vault "$SAFIX_TEST_VAULT" --format json |
      jq -ce 'if type == "array" then map({id, title}) else error("inventory") end'
  fi
}

usage() {
  op service-account ratelimit | awk '$1 == "account" && $2 == "read_write" && $4 ~ /^[0-9]+$/ {print $4; found=1} END {exit !found}'
}

if [[ $client == bw ]]; then
  bw sync >/dev/null || fail 'Cannot refresh Bitwarden.'
  for area in organizations folders; do
    bw list "$area" | jq -e 'type == "array" and all(.[]; .id == null)' >/dev/null || fail "Expected no Bitwarden $area."
  done
  for area in --trash --archived; do
    bw list items "$area" | jq -e '. == []' >/dev/null || fail "Empty Bitwarden $area before testing."
  done
else
  before=$(usage) || fail 'Cannot read service account usage.'
  SAFIX_TEST_VAULT=$(op vault list --format json | jq -er 'if length == 1 and .[0].name == "SafixTest" then .[0].id | select(type == "string" and length > 0) else empty end') || fail 'Grant access only to SafixTest.'
  export SAFIX_TEST_VAULT
fi

items=$(inventory) || fail 'Cannot inventory the test vault.'
suffix="safix-to-$SERVICE|$SERVICE-to-safix|backup|two-way"
if [[ $client == bw ]]; then suffix+='|passkey'; fi
pattern="^safix-$GITHUB_RUN_ID-[0-9]+-[0-9a-f-]{36}-($suffix)$"
if ! printf '%s' "$items" | jq -e --arg pat "$pattern" 'all(.[]; .title | test($pat))' >/dev/null; then
  fail 'Unexpected items or leftovers from another run. Inspect the test vault; nothing was written.'
fi
if [[ $items != '[]' ]]; then
  echo '::warning::Earlier attempts of this run left test items. Inspect and remove them separately.'
fi
unset items
read -r nonce < /proc/sys/kernel/random/uuid
export SAFIX_TEST_MANAGER_RUN=safix-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$nonce

cleanup() {
  local rows ids id result=0
  rows=$(inventory) || fail 'Could not check for leftovers. Inspect the test vault.'
  ids=$(printf '%s' "$rows" | jq -r --arg prefix "$SAFIX_TEST_MANAGER_RUN-" --arg pat "$pattern" '
    .[] | select(.title | startswith($prefix) and test($pat)) | .id | select(test("^[a-zA-Z0-9-]+$"))') || fail 'Cannot identify test items.'
  while IFS= read -r id; do
    [[ -n $id ]] || continue
    if [[ $client == bw ]]; then
      bw delete item "$id" --permanent >/dev/null || result=1
    else
      op item delete "$id" --vault "$SAFIX_TEST_VAULT" >/dev/null || result=1
    fi
  done <<< "$ids"
  inventory | jq -e --arg prefix "$SAFIX_TEST_MANAGER_RUN-" 'all(.[]; .title | startswith($prefix) | not)' >/dev/null || result=1
  if [[ $client == op ]]; then
    after=$(usage) || fail 'Cannot measure service account usage. Inspect the vault for leftovers.'
    printf '1Password account request delta: %d\n' "$((after - before))"
  fi
  (( result == 0 )) || fail 'Cleanup failed. Inspect the test vault for leftovers.'
}
trap cleanup EXIT
trap 'exit 1' TERM INT
if [[ $client == bw ]]; then export BW_SESSION=$session; else export OP_SERVICE_ACCOUNT_TOKEN; fi
"$driver" --ignored --exact live_store_contract --nocapture 2>&1 |
  awk -F '\t' '
    /^safix::bitwarden_(unavailable|locked|command_failed|server_mismatch|item_ambiguous|item_absent|item_empty|stale)$/ ||
    /^safix::onepassword_(unavailable|signed_out|command_failed|passkey_risk|item_absent|item_empty|vault_absent)$/ {code=$0}
    $1 == "STORE" && $3 ~ /^[a-z0-9/-]+$/ && $5 ~ /^(pass|FAIL)$/ {
      print $3, $5 (($5 == "FAIL" && code != "") ? " " code : "")
      code=""; n++
    }
    END {exit !n}' || fail 'Service test failed. Check account permissions, limits and client version.'
