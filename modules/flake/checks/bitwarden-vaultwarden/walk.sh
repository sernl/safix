# Drives the real `bw` client against a Vaultwarden server through
# `safix sync bitwarden`, from a repository that declares in safix.toml.
# Every value is a fixture; the master password is a file only this account
# reads, and it reaches `bw` through --passwordenv and safix through the pty.
set -euo pipefail

server="$1"
# The authority the server's certificate is from, for `bw` and for register.
export NODE_EXTRA_CA_CERTS="$2"
export SSL_CERT_FILE="$2"
email=alice@example.org
work="$(mktemp -d)"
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
bw --nointeraction config server "$server" > /dev/null
BW_PASSWORD="$(cat "$password_file")" bw --nointeraction --raw login "$email" --passwordenv BW_PASSWORD > "$work/session"
BW_SESSION="$(cat "$work/session")"
export BW_SESSION

# An item the pulling mapping reads, made by the client rather than by safix.
bw --nointeraction get template item \
  | jq '.name = "pulled" | .type = 1 | .login = {username: null, password: "vw-pulled-canary", uris: []} | .notes = null' \
  | bw --nointeraction encode | bw --nointeraction create item > /dev/null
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
TOML
git add -A
git commit -qm declare
safix fix --yes > /dev/null
git add -A
git commit -qm policy
printf 'vw-token-canary-1' | safix set alice token > /dev/null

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
  || { cat "$work/first.out" >&2; fail "the first sync failed"; }
cat "$work/first.out"
if grep -q canary "$work/first.out"; then fail "a value reached the screen"; fi
if grep -q 'correct horse' "$work/first.out"; then fail "the master password reached the screen"; fi
[ "$(bw --nointeraction status | jq -r .status)" = locked ] || fail "the run left the client it unlocked unlocked"
[ "$(safix get alice pulled)" = vw-pulled-canary ] || fail "the pull did not bring the item's password into safix"

# ── what the server holds, read back through a session of the test's own ──
BW_SESSION="$(BW_PASSWORD="$(cat "$password_file")" bw --nointeraction --raw unlock --passwordenv BW_PASSWORD)"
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
echo "vaultwarden walk: every claim held"
