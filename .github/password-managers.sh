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
cleanup_run=${CLEANUP_RUN_ID:-}
if [[ -n $cleanup_run ]]; then
  [[ $client == op && $cleanup_run =~ ^[1-9][0-9]*$ ]] || fail 'Invalid cleanup request.'
fi

if [[ $1 == prepare ]]; then
  sudo swapoff -a
  [[ $(stat -f -c %T /dev/shm) == tmpfs ]] || fail 'No memory-backed client home.'
  mkdir -m700 "$root"
  if [[ -z $cleanup_run ]]; then
  zstd -dc tests.zst | sudo "$(command -v nix-store)" --import |
    while IFS= read -r path; do
      if [[ -f $path/setup && -x $path/bin/bitwarden ]]; then ln -s "$path" "$root/suite"; fi
    done
    test -f "$root/suite/setup"
  fi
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
if [[ -z $cleanup_run ]]; then
  # shellcheck source=/dev/null
  source "$root/suite/setup"
fi
"$root/client/bin/$client" --version
bw() { BW_SESSION=$session "$SAFIX_BW" --nointeraction "$@" 2>/dev/null; }
op() { OP_SERVICE_ACCOUNT_TOKEN=$OP_SERVICE_ACCOUNT_TOKEN "$SAFIX_OP" "$@" 2>/dev/null; }

# Only identifiers, titles and a field-presence flag leave the inventory filter.
inventory() {
  if [[ $client == bw ]]; then
    bw sync >/dev/null || return 1
    bw list items | jq -ce 'if type == "array" then map({id, title:.name}) else error("inventory") end'
  else
    op item list --include-archive --vault "$SAFIX_TEST_VAULT" --format json |
      jq -ce --arg vault "$SAFIX_TEST_VAULT" '
        if type == "array" and all(.[]; .vault.id == $vault and (.id | test("^[a-zA-Z0-9]+\\z")))
        then map({id, title, has_fields: any(.. | objects; has("fields") or has("password") or has("value"))})
        else error("inventory") end' 2>/dev/null
  fi
}

usage() {
  op service-account ratelimit | awk -v phase="$1" -v reads="$2" -v writes="$3" '
    BEGIN {need["account read_write"]=reads+writes; need["token read"]=reads; need["token write"]=writes}
    NR == 1 && $1 == "TYPE" && $2 == "ACTION" && $3 == "LIMIT" && $4 == "USED" && $5 == "REMAINING" && $6 == "RESET" {header=1; next}
    {
      key=$1 " " $2
      if (!header || !(key in need) || seen[key]++ || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ || $3 != $4+$5) exit 1
      if (key == "account read_write") printf "1Password daily usage %s: %d/%d\n", phase, $4, $3
      if ($5+0 < need[key]) {
        reset="check op service-account ratelimit"
        if (NF == 9 && $6 ~ /^[0-9]+$/ && $7 ~ /^(second|minute|hour|day)s?$/ && $8 == "from" && $9 == "now") reset=$6 " " $7 " from now"
        printf "::error::Insufficient %s requests: %d remaining, need %d; reset: %s\n", key, $5, need[key], reset
        shortfall=1
      }
    }
    END {for (key in need) if (seen[key] != 1) exit 1; if (shortfall) exit 1}' || fail 'Cannot read sufficient 1Password allowances. Check op service-account ratelimit.'
}

if [[ $client == bw ]]; then
  bw sync >/dev/null || fail 'Cannot refresh Bitwarden.'
  for area in organizations folders; do
    bw list "$area" | jq -e 'type == "array" and all(.[]; .id == null)' >/dev/null || fail "Expected no Bitwarden $area."
  done
  bw list items --trash | jq -e '. == []' >/dev/null || fail 'Empty Bitwarden trash before testing.'
  # On Free, bw ignores --archived and returns the active items again.
  { bw list items && bw list items --archived; } |
    jq -se 'length == 2 and all(.[]; type == "array") and (.[1] == [] or (.[0] | map(.id) | sort) == (.[1] | map(.id) | sort))' >/dev/null ||
    fail 'Empty Bitwarden --archived before testing.'
else
  if [[ -z $cleanup_run ]]; then usage before 570 30; fi
  SAFIX_TEST_VAULT=$(op vault list --format json | jq -er 'if length == 1 and .[0].name == "SafixTest" then .[0].id | select(type == "string" and length > 0) else empty end') || fail 'Grant access only to SafixTest.'
  export SAFIX_TEST_VAULT
fi

items=$(inventory) || fail 'Cannot inventory the test vault.'
suffix="safix-to-$SERVICE|$SERVICE-to-safix|backup|two-way"
if [[ $client == bw ]]; then suffix+='|passkey'; fi
uuid='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
run=$GITHUB_RUN_ID
if [[ -n $cleanup_run ]]; then run='[1-9][0-9]*'; fi
pattern="^safix-$run-[1-9][0-9]*-$uuid-($suffix)\\z"
if ! printf '%s' "$items" | jq -e --arg pat "$pattern" 'all(.[]; .title | test($pat))' >/dev/null; then
  fail 'Unexpected items or leftovers from another run. Inspect the test vault; nothing was written.'
fi
if [[ -n $cleanup_run ]]; then
  ids=$(printf '%s' "$items" | jq -r --arg run "$cleanup_run" '.[] | select(.title | split("-")[1] == $run) | .id')
  count=$(printf '%s' "$ids" | awk 'NF {n++} END {print n+0}')
  usage before "$((10 + 4 * count))" "$count"
  while IFS= read -r id; do
    [[ -n $id ]] || continue
    op item delete "$id" --vault "$SAFIX_TEST_VAULT" >/dev/null || break
  done <<< "$ids"
  remaining=$(inventory) || fail 'Cannot check for leftovers.'
  usage after 0 0
  printf '%s' "$remaining" | jq -er --arg pat "$pattern" --arg run "$cleanup_run" '
    if all(.[]; .title | test($pat)) then
      (map(.title | split("-")[1]) | unique) as $runs |
      ($runs[] | "Remaining run: " + .), (if $runs | index($run) then error("leftovers") else "Cleanup complete." end)
    else error("inventory") end' 2>/dev/null || fail 'Cleanup failed. Inspect the test vault for leftovers.'
  exit 0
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
  if [[ $client == op ]] && printf '%s' "$rows" | jq -e 'any(.[]; .has_fields)' >/dev/null; then
    echo '::error::Item list returned fields instead of metadata.' >&2
    result=1
  fi
  ids=$(printf '%s' "$rows" | jq -r --arg prefix "$SAFIX_TEST_MANAGER_RUN-" --arg pat "$pattern" '
    .[] | select(.title | startswith($prefix) and test($pat)) | .id | select(test("^[a-zA-Z0-9-]+$"))') || fail 'Cannot identify test items.'
  while IFS= read -r id; do
    [[ -n $id ]] || continue
    if [[ $client == bw ]]; then
      bw delete item "$id" --permanent >/dev/null || result=1
    else
      op item delete "$id" --vault "$SAFIX_TEST_VAULT" >/dev/null || { result=1; break; }
    fi
  done <<< "$ids"
  inventory | jq -e --arg prefix "$SAFIX_TEST_MANAGER_RUN-" 'all(.[]; .title | startswith($prefix) | not)' >/dev/null || result=1
  if [[ $client == op ]]; then
    usage after 0 0
  fi
  (( result == 0 )) || fail 'Service inventory check failed. Inspect the test vault for leftovers.'
}
trap cleanup EXIT
trap 'exit 1' TERM INT
if [[ $client == bw ]]; then export BW_SESSION=$session; else export OP_SERVICE_ACCOUNT_TOKEN; fi
"$driver" --ignored --exact live_store_contract --nocapture 2>&1 |
  awk -F '\t' '
    /^safix::bitwarden_(unavailable|locked|command_failed|server_mismatch|blank_search|item_ambiguous|item_absent|item_empty|stale)$/ ||
    /^safix::onepassword_(unavailable|signed_out|command_failed|rate_limited|passkey_risk|item_absent|item_empty|vault_absent)$/ {code=$0}
    $1 == "STORE" && $3 ~ /^[a-z0-9/-]+$/ && $5 ~ /^(pass|FAIL)$/ {
      print $3, $5 (($5 == "FAIL" && code != "") ? " " code : "")
      code=""; n++
    }
    END {exit !n}' || fail 'Service test failed. Check account permissions, limits and client version.'
