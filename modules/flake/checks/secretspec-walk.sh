# The secretspec guide's second route, walked with the real secretspec CLI.
#
# A `safix.toml` repository with a multi-line entry, an entry full of shell
# syntax, an entry another holder holds, an entry never set, a binary entry and
# a second profile; the claim registered by hand and the repository allowed, as
# the guide says; then every outcome the guide states, through `secretspec`
# itself rather than over the endpoint's pipes. Every value is a canary, so
# the last step can prove no log holds one.

set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
home=$work/home
mkdir -p "$home"
export HOME=$home
export XDG_CONFIG_HOME=$home/.config XDG_STATE_HOME=$home/.local/state XDG_CACHE_HOME=$home/.cache
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=alice GIT_AUTHOR_EMAIL=alice@example.invalid
export GIT_COMMITTER_NAME=alice GIT_COMMITTER_EMAIL=alice@example.invalid
export USER=alice LOGNAME=alice

age-keygen -pq=false -o "$work/alice.txt" 2>/dev/null
age-keygen -pq=false -o "$work/bob.txt" 2>/dev/null
export SOPS_AGE_KEY_FILE=$work/alice.txt
alice_recipient=$(age-keygen -y "$work/alice.txt")
bob_recipient=$(age-keygen -y "$work/bob.txt")

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

# What secretspec sees runs with this environment and nothing else: no
# coding-agent variable, no reason, the identity named by file.
session() {
  env -i HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" XDG_STATE_HOME="$XDG_STATE_HOME" \
    XDG_CACHE_HOME="$XDG_CACHE_HOME" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    USER=alice LOGNAME=alice PATH="$PATH" SOPS_AGE_KEY_FILE="$SOPS_AGE_KEY_FILE" "$@"
}

digest() {
  sha256sum | cut -d' ' -f1
}

token='CANARY-token'
# shellcheck disable=SC2016
database='postgres://u:CANARY$(id)`x`;&|"q'\''@h/db?a=1&b=$HOME'
certificate=$'CANARY line one\nline two\n\nline four\n'
staging='CANARY-staging'

repo=$work/my-project
mkdir "$repo"
cd "$repo" || exit 1
git init -q
cat >safix.toml <<EOF
[project]
name = "my-project"
revision = "1.0"

[users.alice]
recipient = "$alice_recipient"

[users.bob]
recipient = "$bob_recipient"

[profiles.default]
API_TOKEN = { description = "the API token", held_by = "alice" }
DATABASE_URL = { description = "shell syntax", held_by = "alice" }
TLS_KEY = { description = "multi-line", held_by = "alice" }
BOB_TOKEN = { description = "held by bob", held_by = "bob" }
UNSET_ONE = { description = "never set", held_by = "alice" }
RAW = { description = "not text", held_by = "alice" }

[profiles.staging]
API_TOKEN = { description = "the staging token", held_by = "alice" }
EOF
safix fix --yes >/dev/null 2>&1
git add -A
git commit -qm declare
printf '%s' "$token" | safix set alice api_token >/dev/null 2>&1
printf '%s' "$database" | safix set alice database_url >/dev/null 2>&1
printf '%s' "$certificate" | safix set alice tls_key >/dev/null 2>&1
printf '%s' "$staging" | safix set alice api_token--staging >/dev/null 2>&1
printf 'CANARY\377\376' | safix set alice raw >/dev/null 2>&1
printf 'CANARY-bob' | SOPS_AGE_KEY_FILE=$work/bob.txt safix set bob bob_token >/dev/null 2>&1
[ -z "$(git status --porcelain)" ] || fail "the fixture left uncommitted changes"

manifest() {
  cat <<EOF
[project]
name = "my-project"
revision = "1.0"
$1
[providers]
safix = "safix://alice"

[profiles.default.defaults]
providers = ["safix"]

[profiles.default]
API_TOKEN = { description = "the API token" }
DATABASE_URL = { description = "the database", ref = { item = "database_url" } }
TLS_KEY = { description = "multi-line" }
$2
EOF
}
manifest "" "" >secretspec.toml

# Register by hand, once, and allow the repository.
session safix provider register 2>/dev/null
claim=$XDG_CONFIG_HOME/secretspec/providers.d/safix.secretspec.json
if [ ! -f "$claim" ] || [ -L "$claim" ]; then fail "no regular claim at $claim"; fi
[ "$(session safix provider register 2>&1)" = "already registered: $claim" ] ||
  fail "a second register did not leave the identical claim as it was"
session safix provider allow "$repo" >/dev/null 2>&1

log=$XDG_STATE_HOME/safix/access.jsonl
records() {
  if [ -f "$log" ]; then wc -l <"$log"; else echo 0; fi
}
last() {
  tail -n 1 "$log" | jq -r "$1"
}
before=$(git ls-files -z | xargs -0 sha256sum | digest)

# Values cross byte for byte, the trailing newline and the shell syntax included.
# shellcheck disable=SC2016
got=$(session secretspec run -- sh -c '
  printf "%s" "$API_TOKEN" | sha256sum
  printf "%s" "$DATABASE_URL" | sha256sum
  printf "%s" "$TLS_KEY" | sha256sum') || fail "secretspec run failed"
got=$(printf '%s\n' "$got" | cut -d' ' -f1 | tr '\n' ' ')
want="$(printf '%s' "$token" | digest) $(printf '%s' "$database" | digest) $(printf '%s' "$certificate" | digest) "
[ "$got" = "$want" ] || fail "secretspec run delivered different bytes: $got, wanted $want"
[ "$(session secretspec get TLS_KEY | digest)" = "$(printf '%s' "$certificate" | digest)" ] ||
  fail "secretspec get changed the multi-line value"

# secretspec check resolves every value, so each read is decrypted and recorded.
start=$(records)
session secretspec check --no-prompt >/dev/null 2>&1 || fail "secretspec check failed"
[ "$(($(records) - start))" = 3 ] || fail "secretspec check did not record one read per key"
[ "$(last .verb)" = provider ] || fail "the record's verb is not provider"

# The reason secretspec passes, else SAFIX_REASON.
session secretspec get --reason from-the-flag API_TOKEN >/dev/null
[ "$(last '.reason + " " + .reason_source')" = "from-the-flag protocol" ] ||
  fail "the --reason was not recorded as the protocol's"
session SAFIX_REASON=from-safix secretspec get API_TOKEN >/dev/null
[ "$(last '.reason + " " + .reason_source')" = "from-safix environment" ] ||
  fail "SAFIX_REASON was not recorded as the environment's"

# In a coding-agent session secretspec's own default policy refuses a read with
# no reason before it starts the endpoint, so nothing is recorded.
start=$(records)
if session CLAUDECODE=1 secretspec get API_TOKEN >/dev/null 2>&1; then
  fail "an agent session read without a reason succeeded"
fi
[ "$(records)" = "$start" ] || fail "secretspec's own refusal reached the endpoint"
# With that policy switched off, safix's refuses SAFIX_REASON there and records
# the refusal.
manifest "require_reason = false" "" >secretspec.toml
if session CLAUDECODE=1 SAFIX_REASON=not-enough secretspec get API_TOKEN >/dev/null 2>&1; then
  fail "an agent session read with SAFIX_REASON alone succeeded"
fi
[ "$(last '.outcome + " " + .actor.agent')" = "refused claude-code" ] ||
  fail "safix did not record the agent session's read as refused"
manifest "" "" >secretspec.toml
session CLAUDECODE=1 secretspec get --reason agent-ok API_TOKEN >/dev/null ||
  fail "an agent session read with --reason failed"
[ "$(last '.outcome + " " + .reason')" = "allowed agent-ok" ] ||
  fail "the agent session's reasoned read was not recorded as allowed"

# Not found, refused, and the whole batch failing with one refused key.
manifest "" 'NOT_DECLARED = { description = "nothing declares it" }
UNSET_ONE = { description = "never set" }
BOB_TOKEN = { description = "held by bob" }
RAW = { description = "not text" }' >secretspec.toml
for key in NOT_DECLARED UNSET_ONE; do
  out=$(session secretspec get "$key" 2>&1) && fail "$key was found"
  case $out in *"Secret '$key' not found"*) ;; *) fail "$key: $out" ;; esac
done
out=$(session secretspec get BOB_TOKEN 2>&1) && fail "bob's entry was read"
case $out in *"permission denied"*) ;; *) fail "BOB_TOKEN: $out" ;; esac
out=$(session secretspec get RAW 2>&1) && fail "a binary value was served"
case $out in *"operation failed"*) ;; *) fail "RAW: $out" ;; esac
out=$(session secretspec check --no-prompt 2>&1) && fail "check passed with bob's entry in it"
case $out in *"permission denied"*) ;; *) fail "check with BOB_TOKEN: $out" ;; esac

# A profile safix declares is read from it; one it does not is refused.
manifest "" '[profiles.staging.defaults]
providers = ["safix"]

[profiles.staging]
API_TOKEN = { description = "staging" }

[profiles.prod.defaults]
providers = ["safix"]

[profiles.prod]
API_TOKEN = { description = "not a safix profile" }' >secretspec.toml
[ "$(session secretspec get --profile staging API_TOKEN | digest)" = "$(printf '%s' "$staging" | digest)" ] ||
  fail "the staging profile's value was not served"
out=$(session secretspec get --profile prod API_TOKEN 2>&1) && fail "an undeclared profile was served"
case $out in *"invalid params"*) ;; *) fail "prod: $out" ;; esac

# Writes are refused and the repository is untouched.
manifest "" 'NEW_ONE = { description = "only in the dotenv" }
UNSET_ONE = { description = "never set", type = "password", generate = true }' >secretspec.toml
session secretspec set API_TOKEN CANARY-written >/dev/null 2>&1 && fail "secretspec set succeeded"
session secretspec get UNSET_ONE >/dev/null 2>&1 && fail "a generated value was served"
printf 'NEW_ONE=CANARY-imported\n' >"$work/import.env"
session secretspec import "dotenv://$work/import.env" >/dev/null 2>&1 && fail "secretspec import succeeded"
[ "$(git ls-files -z | xargs -0 sha256sum | digest)" = "$before" ] || fail "a refused write changed a tracked file"
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "a refused write left the index changed"
manifest "" "" >secretspec.toml

# The identity has to be named by file: the key itself in SOPS_AGE_KEY is not
# one of the variables the claim lists.
out=$(env -i HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" XDG_STATE_HOME="$XDG_STATE_HOME" \
  PATH="$PATH" SOPS_AGE_KEY="$(grep AGE-SECRET-KEY "$work/alice.txt")" \
  secretspec get API_TOKEN 2>&1) && fail "a read with SOPS_AGE_KEY alone succeeded"
case $out in *"permission denied"*) ;; *) fail "SOPS_AGE_KEY: $out" ;; esac

# Only the listed repository is served, and revoking takes it off.
cp -r "$repo" "$work/other"
(cd "$work/other" && session secretspec get API_TOKEN >/dev/null 2>&1) && fail "a repository not on the list was served"
session safix provider revoke "$repo" >/dev/null 2>&1
session secretspec get API_TOKEN >/dev/null 2>&1 && fail "a revoked repository was served"
session safix provider allow "$repo" >/dev/null 2>&1

# Neither log holds a value.
if grep -r CANARY "$XDG_STATE_HOME"; then
  fail "a log holds a value"
fi
echo "secretspec walk: every stated outcome observed"
