#!/usr/bin/env bash
# The whole life of a vault, run with the packaged `safix` over two git
# repositories: a vault that starts empty, then a fleet that moves into one,
# drifts, is repaired, enrolls a key, rotates, takes in another tool's file,
# hands values to a process and to an installer, and moves out again.
#
# Every projection the command reads is evaluated from the real modules, so a
# name one projection spells differently from another fails here. Run it in an
# empty directory with HOME set to a scratch directory, a git identity
# configured, SAFIX_NIX naming ./offline-nix.sh, and nixpkgs, home-manager and
# safix on NIX_PATH.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$PWD"

fail() {
  echo "vault walk: $*" >&2
  exit 1
}

# The value an entry holds, compared with the one it should.
holds() {
  test "$(safix get "$1" "$2")" = "$3" || fail "$1's $2 does not hold what was stored"
}

store() {
  printf '%s' "$3" | safix set "$1" "$2"
}

# `safix check` with nothing to report beyond notes.
clean() {
  safix check || fail "check reports drift $1"
}

# `safix check` reporting exactly the failing findings named, sorted.
reports() {
  local found
  if found="$(safix check --json)"; then
    fail "check reports no drift, expected: $*"
  fi
  found="$(jq -r '[.findings[] | select(.fails) | .code] | unique | join(" ")' <<<"$found")"
  test "$found" = "$*" || fail "check reports '$found', expected '$*'"
}

refuses() {
  local code="$1"
  shift
  if printf 'refused' | "$@" >"$work/refused" 2>&1; then
    fail "'$*' was not refused"
  fi
  grep -qF "$code" "$work/refused" || {
    cat "$work/refused" >&2
    fail "'$*' did not refuse with $code"
  }
}

# Commit what `fix` left, in the order the guide gives.
commit_both() {
  git -C "$SAFIX_VAULT_ROOT" add --all
  git -C "$SAFIX_VAULT_ROOT" diff --cached --quiet ||
    git -C "$SAFIX_VAULT_ROOT" commit -qm 'converge'
  git add --all
  git diff --cached --quiet || git commit -qm "$1"
}

# Nothing left behind uncommitted by a verb that commits for itself.
committed() {
  test -z "$(git -C "$SAFIX_VAULT_ROOT" status --porcelain)" || fail "$1 left the vault dirty"
  test -z "$(git status --porcelain)" || fail "$1 left the fleet dirty"
}

# No person or entry is named by a path, a line or a message of the vault's.
# Every pattern is long enough, or holds a hyphen, that ciphertext in base64
# does not spell it by chance.
names_nothing() {
  local names='alice|carol|api_token|db-password|legacy-token|set-later|service-config|team-token|fleet-token|minted-later|session-key|session-id|carol-note|deploy-key'
  local commit status
  if git -C "$SAFIX_VAULT_ROOT" log --all --format=%B --name-only | grep -E "$names"; then
    fail "a path or message in the vault names what it holds"
  fi
  # 1 is no match; anything above it is a search that did not run.
  for commit in $(git -C "$SAFIX_VAULT_ROOT" rev-list --all); do
    status=0
    git -C "$SAFIX_VAULT_ROOT" --no-pager grep -E "$names" "$commit" -- || status=$?
    test "$status" = 1 || fail "a file in the vault names what it holds, or was not searched"
  done
}

empty_vault() {
  git init -q "$1"
  git -C "$1" commit -q --allow-empty -m 'an empty vault'
}

# The path of the vault document an entry is placed in.
document() {
  safix_placements | jq -r ".$1[\"$2\"].file"
}

safix_placements() {
  "$SAFIX_NIX" eval --json --file "$SAFIX_ENTRY" safix.lib.placements
}

(umask 077 && mkdir -p "$HOME/.config/sops/age" "$HOME/.ssh" keys)
export SOPS_AGE_KEY_FILE="$HOME/.config/sops/age/keys.txt"
for person in alice bob carol erin spare; do
  age-keygen -pq=false -o "keys/$person" 2>/dev/null
done
recipient() {
  age-keygen -y "$work/keys/$1"
}
ssh-keygen -q -t ed25519 -N '' -C '' -f "$HOME/.ssh/id_ed25519"
ssh-keygen -q -t ed25519 -N '' -C '' -f keys/spare-ssh
ssh_recipient() {
  cut -d' ' -f1,2 "$1"
}
grep -h '^AGE-SECRET-KEY-' keys/alice keys/carol >"$HOME/.config/sops/age/keys.txt"
chmod 600 "$HOME/.config/sops/age/keys.txt"

# ── a vault from the start ──
mkdir shop
cd shop
empty_vault "$work/vault"
git init -q .
printf 'API_TOKEN=unread\n' >"$work/dotenv"
safix init --from "$work/dotenv" --user alice --recipient "$(recipient alice)" --project shop --yes
cp "$here/declared-entry.nix" entry.nix
cp "$here/vault.nix" .
export SAFIX_ENTRY="$PWD/entry.nix" SAFIX_VAULT_ROOT="$work/vault"
safix fix --yes
commit_both 'shop: a vault'
store alice api_token 'kept in an empty vault'
holds alice api_token 'kept in an empty vault'
committed 'set'
clean 'after the first value of an empty vault'
names_nothing
cd "$work"
unset SAFIX_ENTRY SAFIX_VAULT_ROOT
mv shop vault "$(mktemp -d)"

# ── a fleet with no vault ──
mkdir -p fleet/safix
cp -r "$here/users" fleet/safix/users
chmod -R u+w fleet
cd fleet
cp "$here/entry.nix" .
for person in alice bob carol; do
  sed -i "s|@$person@|$(recipient "$person")|" "safix/users/$person.nix"
done
sed -i "s|@dana@|$(ssh_recipient "$HOME/.ssh/id_ed25519.pub")|" safix/users/dana.nix
git init -q .
export SAFIX_ENTRY="$PWD/entry.nix"
safix fix --yes
git add --all
git commit -qm 'declarations and policy'
store alice db-password 'readable'
store alice team-token 'shared with bob'
store alice fleet-token 'carried by both'
store alice service-config 'a json document'
store carol carol-note 'a note'
store dana deploy-key 'a raw age file'
safix generate --yes alice session-key
session_key="$(safix get alice session-key)"

# ── moving into a vault ──
empty_vault "$work/vault"
cp "$here/vault.nix" .
git add vault.nix
git commit -qm 'a vault'
export SAFIX_VAULT_ROOT="$work/vault"
if safix check --json >"$work/pending"; then
  fail 'check reports nothing to move'
fi
jq -e '[.findings[].code] | index("safix::check::vault_relocation_pending")' "$work/pending" >/dev/null ||
  fail 'check does not report the documents still to move'
safix fix --yes
commit_both 'moved into the vault'
test -z "$(git ls-files secrets public state)" || fail 'a moved file is still in the fleet'
holds alice db-password 'readable'
holds alice team-token 'shared with bob'
holds alice service-config 'a json document'
holds bob fleet-token 'carried by both'
holds carol carol-note 'a note'
holds dana deploy-key 'a raw age file'
holds alice session-key "$session_key"

# ── writing into it ──
store alice db-password 'written in the vault'
holds alice db-password 'written in the vault'
store alice set-later 'set after the move'
holds alice set-later 'set after the move'
printf '#!/bin/sh\nprintf "a longer note" >"$1"\n' >"$work/editor"
chmod +x "$work/editor"
VISUAL="$work/editor" safix edit carol carol-note
holds carol carol-note 'a longer note'
safix generate --yes alice
test -n "$(safix get alice minted-later)" || fail 'the generator minted nothing'
printf 'from another tool' | age -r "$(recipient carol)" -o "$work/legacy.age"
jq -n --arg recipient "$(recipient alice)" --arg work "$work" '{
  version: 1, deploymentTarget: "declared", receipt: "receipt.json",
  sourceIdentities: { ageKeyFile: "\($work)/keys/carol" },
  targetIdentities: { ageKeyFile: "\($work)/keys/alice" },
  entries: [ {
    name: "legacy-token",
    source: { path: "legacy.age", format: "age", key: "" },
    destination: { user: "alice" },
    recipients: [ $recipient ]
  } ]
}' >"$work/plan.json"
safix migrate "$work/plan.json"
holds alice legacy-token 'from another tool'
safix adduser --yes erin "$(recipient erin)"
committed 'a verb that commits'
safix list alice | tee "$work/list"
grep -q 'db-password' "$work/list" || fail 'list does not name an entry'
clean 'over a converged vault'

# ── a recipient added and taken away ──
opens() {
  SOPS_AGE_KEY_FILE="$work/keys/spare" HOME="$work/nobody" \
    sops decrypt "$SAFIX_VAULT_ROOT/$(document alice db-password)" >/dev/null 2>&1
}
spare="spare.key = \"$(recipient spare)\";"
spare_ssh="spare-ssh.key = \"$(ssh_recipient "$work/keys/spare-ssh.pub")\";"
sed -i "s|recoveryRecipients = { };|recoveryRecipients = { $spare };|" safix/users/alice.nix
sed -i "s|recoveryRecipients = { };|recoveryRecipients = { $spare_ssh };|" safix/users/dana.nix
git commit -qam 'a second key each'
reports safix::check::age_audience_changed safix::check::policy_differs safix::check::recipient_drift safix::check::recipient_tag_drift
refuses safix::recipient_drift safix set alice db-password
holds alice db-password 'written in the vault'
safix fix --yes
commit_both 'converge on the second keys'
clean 'after fix added a recipient'
opens || fail 'fix did not wrap the document to the added recipient'
sed -i "s|recoveryRecipients = { .* };|recoveryRecipients = { };|" safix/users/alice.nix safix/users/dana.nix
git commit -qam 'the second keys leave'
reports safix::check::age_audience_changed safix::check::policy_differs safix::check::recipient_drift safix::check::recipient_tag_drift
safix fix --yes
commit_both 'converge without them'
clean 'after fix removed a recipient'
if opens; then
  fail 'fix left a removed recipient on the document'
fi

# ── a carrier dropped ──
sed -i '/carries.fleet-token/d' safix/users/bob.nix
git commit -qam 'bob no longer carries it'
reports safix::check::generated_orphan safix::check::shared_stray_revocation safix::check::valueless_name
stray="$(safix check --json | jq -c '.findings[] | select(.code == "safix::check::shared_stray_revocation")' || true)"
test "$(jq -r '"\(.name) \(.named | join(","))"' <<<"$stray")" = 'fleet-token bob' ||
  fail 'the revocation does not name the entry and who can still open it'
store alice fleet-token 'minted without bob'
sops unset "$SAFIX_VAULT_ROOT/$(jq -r .strayFile <<<"$stray")" "[\"$(jq -r .key <<<"$stray")\"]"
commit_both 'the revoked copy goes'
safix prune --yes
clean 'after the revoked copy went'

# ── a key enrolled, a value rotated ──
safix enroll carol --plugin tpm --trust-declared-recipients
committed 'enroll'
clean 'after an enrollment'
session_key="$(safix get alice session-key)"
safix rotate --yes alice session-key
test "$(safix get alice session-key)" != "$session_key" || fail 'rotate kept the value'
committed 'rotate'
clean 'after a rotation'
names_nothing

# ── values handed on ──
delivered="$(safix run --only db-password alice -- sh -c 'printf %s "$DB_PASSWORD"')"
test "$delivered" = 'written in the vault' || fail 'run delivered another value'
safix env --only team-token --format json alice | jq -e '.TEAM_TOKEN == "shared with bob"' >/dev/null ||
  fail 'env printed another value'
# The nested nix keeps its store under HOME in a build sandbox, so the store
# paths the manifest names are read from there.
store_root="$HOME/.local/share/nix/root"
"$SAFIX_NIX" eval --raw --file "$SAFIX_ENTRY" manifest >"$work/manifest.json"
if [ -d "$store_root/nix/store" ]; then
  sed -i "s|\"/nix/store/|\"$store_root/nix/store/|g" "$work/manifest.json"
fi
export XDG_RUNTIME_DIR="$work/run"
mkdir -m 700 "$XDG_RUNTIME_DIR"
safix install --ignore-passwd "$work/manifest.json"
for entry in db-password team-token service-config session-key legacy-token; do
  test "$(cat "$XDG_RUNTIME_DIR/safix/$entry")" = "$(safix get alice "$entry")" ||
    fail "the installed $entry is not the vault's"
done

# ── moving out again ──
session_key="$(safix get alice session-key)"
safix fix --vault-rollback
git rm -q vault.nix
git add --all
git commit -qm 'leave the vault'
unset SAFIX_VAULT_ROOT
holds alice db-password 'written in the vault'
holds alice session-key "$session_key"
holds carol carol-note 'a longer note'
holds dana deploy-key 'a raw age file'
clean 'after leaving the vault'
