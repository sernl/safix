# Drives the real `bw` client against a Vaultwarden server through
# `safix sync bitwarden`, from a repository that declares in safix.toml.
# The client home and the master's input file live only on guest tmpfs.
set -euo pipefail

server="$1"
# The authority the server's certificate is from, for `bw` and for register.
export NODE_EXTRA_CA_CERTS="$2"
export SSL_CERT_FILE="$2"
email=alice@example.org
work="$(mktemp -d /dev/shm/safix-XXXXXXXX)"
export BITWARDENCLI_APPDATA_DIR="$work/client"
trap 'rm -rf "$work"' EXIT
password_file="$work/master"
printf 'correct horse battery staple vw\n' > "$password_file"
chmod 600 "$password_file"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# ── the account, the client and the session ──
register "$server" "$email" "$password_file"
bw --version
bw --nointeraction config server "$server" > /dev/null
BW_SESSION="$(bw --nointeraction --raw login "$email" --passwordfile "$password_file")"
export BW_SESSION

# An item the pulling mapping reads, made by the client rather than by safix.
bw --nointeraction get template item \
  | jq '.name = "pulled" | .type = 1 | .login = {username: null, password: "vw-pulled-canary", uris: []} | .notes = null' \
  | bw --nointeraction encode | bw --nointeraction create item > /dev/null
org=$(bw --nointeraction list organizations | jq -er '.[] | select(.name == "Fixture") | .id')
collection=$(bw --nointeraction list org-collections --organizationid "$org" | jq -er '.[] | select(.name == "Team") | .id')
folder=$(printf '%s' '{"name":"work"}' | bw --nointeraction encode | bw --nointeraction create folder | jq -er .id)
bw --nointeraction get template item | jq --arg org "$org" --arg collection "$collection" --arg folder "$folder" '
  .name = "team" | .type = 1 | .organizationId = $org | .collectionIds = [$collection] |
  .folderId = $folder | .login = {username: null, password: "fixture", uris: []}' \
  | bw --nointeraction encode | bw --nointeraction create item >/dev/null
bw --nointeraction lock > /dev/null
unset BW_SESSION
[ "$(bw --nointeraction status | jq -r .status)" = locked ] || fail "the client is not locked before the run"

# ── the repository ──
repo="$work/repo"
mkdir -p "$repo"
cd "$repo"
git init -q
git config user.email alice@example.org
git config user.name alice
export SOPS_AGE_KEY_FILE="$work/age.txt"
age-keygen -o "$SOPS_AGE_KEY_FILE" 2> /dev/null
recipient="$(age-keygen -y "$SOPS_AGE_KEY_FILE")"
cat > safix.toml <<TOML
[project]
name = "vaultwarden"
revision = "1.0"

[users.alice]
recipient = "$recipient"

[profiles.default]
TOKEN = { held_by = "alice" }
PULLED = { held_by = "alice" }
TEAM = { held_by = "alice" }

[bitwarden]
server = "$server"

[bitwarden.mappings.token]
mode = "two-way"
safix = { user = "alice", name = "token" }
bitwarden = { item = "token", fields = { username = "alice", url = "https://example.invalid", notes = "kept by safix" } }

[bitwarden.mappings.pulled]
mode = "bitwarden-to-safix"
safix = { user = "alice", name = "pulled" }
bitwarden = { item = "pulled" }

[bitwarden.mappings.team]
mode = "safix-to-bitwarden"
safix = { user = "alice", name = "team" }
bitwarden = { folder = "work", item = "team" }
TOML
git add -A
git commit -qm declare
safix fix --yes > /dev/null
git add -A
git commit -qm policy
printf 'vw-token-canary-1' | safix set alice token > /dev/null
printf 'vw-team-canary' | safix set alice team > /dev/null

# ── a locked client: safix unlocks it on the terminal and locks it again ──
# The password is typed only once safix has asked for it, because the prompt
# discards what was typed before it appeared.
typed_when_asked() {
  for _ in $(seq 600); do
    if grep -q 'password:' "$work/first.out" 2> /dev/null; then break; fi
    sleep 0.2
  done
  cat "$password_file"
}
# By its path: the shell `script` starts may set a PATH of its own.
typed_when_asked | script -qefc "$(command -v safix) sync bitwarden" /dev/null > "$work/first.out" 2>&1 \
  || fail "the first sync failed"
if grep -q canary "$work/first.out"; then fail "a value reached the screen"; fi
if grep -q 'correct horse' "$work/first.out"; then fail "the master password reached the screen"; fi
[ "$(bw --nointeraction status | jq -r .status)" = locked ] || fail "the run left the client it unlocked unlocked"
[ "$(safix get alice pulled)" = vw-pulled-canary ] || fail "the pull did not bring the item's password into safix"

# ── what the server holds, read back through a session of the test's own ──
BW_SESSION="$(bw --nointeraction --raw unlock --passwordfile /dev/stdin < "$password_file")"
export BW_SESSION
bw --nointeraction sync > /dev/null
token_id="$(bw --nointeraction list items --search token | jq -r '[.[] | select(.name == "token")] | if length == 1 then .[0].id else error("not one item") end')"
item="$(bw --nointeraction get item "$token_id")"
[ "$(jq -r .login.password <<< "$item")" = vw-token-canary-1 ] || fail "the push did not reach the server"
[ "$(jq -r .login.username <<< "$item")" = alice ] || fail "the username did not reach the server"
[ "$(jq -r '.login.uris[0].uri' <<< "$item")" = https://example.invalid ] || fail "the url did not reach the server"
[ "$(jq -r .notes <<< "$item")" = "kept by safix" ] || fail "the notes did not reach the server"

# ── the vault changes; an unlocked client is used as found and left so ──
jq '.login.password = "vw-token-canary-2"' <<< "$item" | bw --nointeraction encode | bw --nointeraction edit item "$token_id" > /dev/null
safix sync bitwarden > "$work/second.out" 2>&1 || { cat "$work/second.out" >&2; fail "the second sync failed"; }
cat "$work/second.out"
[ "$(safix get alice token)" = vw-token-canary-2 ] || fail "the two-way mapping did not take the vault's change"
[ "$(bw --nointeraction status | jq -r .status)" = unlocked ] || fail "the run locked a client it did not unlock"

# ── converged: a third run writes nothing ──
bw --nointeraction sync > /dev/null
before="$(bw --nointeraction get item "$token_id" | jq -r .revisionDate)"
safix sync bitwarden > "$work/third.out" 2>&1 || { cat "$work/third.out" >&2; fail "the third sync failed"; }
bw --nointeraction sync > /dev/null
after="$(bw --nointeraction get item "$token_id" | jq -r .revisionDate)"
[ "$before" = "$after" ] || fail "a converged run rewrote the item"
[ "$(bw --nointeraction list items --search token | jq '[.[] | select(.name == "token")] | length')" = 1 ] \
  || fail "a run created a second item"

bw --nointeraction list items --search team | jq -e --arg org "$org" --arg c "$collection" --arg f "$folder" '
  length == 1 and .[0].organizationId == $org and .[0].collectionIds == [$c] and .[0].folderId == $f and
  .[0].login.password == "vw-team-canary"' >/dev/null || fail "the organization edit changed placement or value"

# A different client adds a FIDO record while the first still has an old cache.
other() { BITWARDENCLI_APPDATA_DIR="$work/other" bw --nointeraction "$@"; }
other config server "$server" >/dev/null
other_session=$(other --raw login "$email" --passwordfile "$password_file")
second() { BW_SESSION=$other_session other "$@"; }
second get item "$token_id" | jq '.login.fido2Credentials = [{
  credentialId: "72a15c82-5915-4a90-8cb4-c22eeeadfe90", keyType: "public-key", keyAlgorithm: "ECDSA",
  keyCurve: "P-256", keyValue: "fixture", rpId: "example.invalid", userHandle: "YWxpY2U",
  userName: "alice", counter: "0", rpName: "Fixture", userDisplayName: "alice",
  discoverable: "true", creationDate: "2026-01-01T00:00:00.000Z"}]' \
  | bw --nointeraction encode | second edit item "$token_id" >/dev/null
credentials() {
  second sync >/dev/null
  second get item "$token_id" | jq -ceS '.login.fido2Credentials | select(length == 1 and (.[0] | length) == 13)'
}
original=$(credentials) || fail "bw did not store the complete FIDO record"
printf 'vw-token-canary-3' | safix set alice token >/dev/null
safix sync bitwarden >/dev/null || fail "the passkey edit failed"
[[ $(credentials) == "$original" ]] || fail "the edit changed a FIDO member"

# Interpose only on the second refresh, after the decision and before the edit.
export work token_id
cat > "$HOME/interpose" <<'SCRIPT'
#!/usr/bin/env bash
set -euo pipefail
if [[ " $* " == *' sync '* ]]; then
  if [[ -f $work/read ]]; then
    (
      export BITWARDENCLI_APPDATA_DIR="$work/other"
      BW_SESSION=$(bw --nointeraction --raw unlock --passwordfile "$work/master")
      export BW_SESSION
      bw --nointeraction get item "$token_id" | jq '.login.fido2Credentials[0].counter = "1"' \
        | bw --nointeraction encode | bw --nointeraction edit item "$token_id" >/dev/null
    )
  fi
  touch "$work/read"
fi
exec bw "$@"
SCRIPT
chmod 700 "$HOME/interpose"
printf 'vw-token-canary-4' | safix set alice token >/dev/null
if SAFIX_BW="$HOME/interpose" safix sync bitwarden token >"$work/race" 2>&1; then fail "accepted stale edit"; fi
grep -q 'changed after it was read' "$work/race" || fail "the revision guard did not fire"
other_session=$(other --raw unlock --passwordfile "$password_file")
[[ $(credentials) == "$(jq -cS '.[0].counter = "1"' <<<"$original")" ]] || fail "lost the other client's edit"
second logout >/dev/null

# No timer should need two bw processes per unchanged Login.
(
  mkdir "$work/fifty"
  cd "$work/fifty"
  git init -q
  git config user.email alice@example.org
  git config user.name alice
  {
    printf '[project]\nname = "fifty"\nrevision = "1.0"\n[bitwarden]\nserver = "%s"\n' "$server"
    printf '[users.alice]\nrecipient = "%s"\n[profiles.default]\n' "$recipient"
    for n in {01..50}; do printf 'ENTRY%s = { held_by = "alice" }\n' "$n"; done
    for n in {01..50}; do
      cat <<TOML
[bitwarden.mappings.entry$n]
mode = "bitwarden-to-safix"
safix = { user = "alice", name = "entry$n" }
bitwarden = { item = "entry$n" }
TOML
    done
  } > safix.toml
  git add safix.toml
  git commit -qm declare
  safix fix --yes >/dev/null
  {
    echo 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp'
    for n in {01..50}; do printf ',0,login,entry%s,,,0,,alice,fixture%s,\n' "$n" "$n"; done
  } > "$work/import.csv"
  bw --nointeraction import bitwardencsv "$work/import.csv" >/dev/null
  safix sync bitwarden >/dev/null
  git add -A
  git commit -qm imported
  cat > "$work/count" <<'SCRIPT'
#!/usr/bin/env bash
printf '%s\n' "$2" >> "$work/calls"
exec bw "$@"
SCRIPT
  chmod 700 "$work/count"
  start=$SECONDS
  SAFIX_BW="$work/count" safix sync bitwarden >/dev/null
  elapsed=$((SECONDS - start))
  echo "50 unchanged: $elapsed seconds, $(wc -l < "$work/calls") bw calls"
  [[ $(grep -cx list "$work/calls") == 50 ]] || fail 'expected one search per item'
  if grep -Eq '^(get|edit|create)$' "$work/calls"; then fail 'extra read or write'; fi
  [[ -z $(git status --porcelain) ]] || fail 'unexpected local write'
)

SAFIX_BW=$(command -v bw)
export SAFIX_BW SAFIX_TEST_MANAGER_RUN=safix-vaultwarden
bitwarden --ignored --exact live_store_contract --nocapture
echo "vaultwarden walk: every claim held"
