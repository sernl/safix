#!/usr/bin/env bash
# The whole life of a vault, run with the packaged `safix` over two git
# repositories: a vault that starts empty, then a fleet that moves into one,
# drifts, is repaired, enrolls a key, rotates, takes in another tool's file,
# admits a new machine and a recovery key, changes its naming key, hands values to a process and to an installer, and moves out again.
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
  local names='alice|kiosk|door_pin|tls-key|tls-cert|app-keystore|carol|api_token|db-password|legacy-token|set-later|service-config|team-token|fleet-token|minted-later|session-key|session-id|carol-note|deploy-key'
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
for person in alice bob carol erin spare paper kiosk; do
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
sed -i 's|^\[profiles.default\]$|&\nDOOR_PIN = { prompt = true }|' safix.toml
grep -q '^DOOR_PIN' safix.toml || fail 'safix.toml has no default profile to declare in'
export SAFIX_ENTRY="$PWD/entry.nix" SAFIX_VAULT_ROOT="$work/vault"
safix fix --yes
commit_both 'shop: a vault'
store alice api_token 'kept in an empty vault'
holds alice api_token 'kept in an empty vault'
committed 'set'
expect "$here/door-pin.exp" | tr -d '\r' ||
  fail 'a run did not ask for the prompted entry and deliver the answer'
holds alice door_pin 4711
committed 'a run that stored an answer'
clean 'after the first values of an empty vault'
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
sed -i "s|@paper@|$(recipient paper)|" safix/users/alice.nix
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
test "$(safix get alice session-id)" = "$(cat public/safix/users/alice/session-id/value)" ||
  fail 'get does not print a public output'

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
store alice set-later 'set before the move'
store alice db-password 'another value'
refuses safix::vault_relocation_conflict safix fix --yes
committed 'a move refused over two values'
store alice db-password 'readable'
readable=secrets/safix/users/alice/secrets.yaml
sops set "$readable" '["left-behind"]' '"nobody declares this"'
git commit -qam 'a value nothing claims'
refuses safix::vault_relocation_unclaimed safix fix --yes
committed 'a refused move'
sops unset "$readable" '["left-behind"]'
git commit -qam 'and its removal'
safix fix --yes
commit_both 'moved into the vault'
test -z "$(git ls-files secrets public state)" || fail 'a moved file is still in the fleet'
holds alice db-password 'readable'
holds alice set-later 'set before the move'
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
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=walk \
  -keyout "$work/tls.key" -out "$work/tls.pem" 2>/dev/null
safix set alice tls-key <"$work/tls.key"
safix set alice tls-certificate <"$work/tls.pem"
safix generate --yes alice
test -n "$(safix get alice minted-later)" || fail 'the generator minted nothing'
opens_keystore() {
  safix get alice app-keystore >"$work/app.p12"
  PASSWORD="$(safix get alice minted-later)" \
    openssl pkcs12 -in "$work/app.p12" -passin env:PASSWORD -nokeys |
    openssl x509 -noout -subject | grep -q walk || fail "the keystore does not open $1"
}
opens_keystore 'after it was built'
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

# Whether one key alone opens the document an entry of alice's is in.
opened_by() {
  SOPS_AGE_KEY_FILE="$work/keys/$1" HOME="$work/nobody" \
    sops decrypt "$SAFIX_VAULT_ROOT/$(document alice "$2")" >/dev/null 2>&1
}

# ── a machine granted to before it has a key ──
cp "$here/kiosk.nix" safix/users/
chmod u+w safix/users/kiosk.nix
git add safix/users/kiosk.nix
git commit -qm 'a machine to come'
safix fix --yes
commit_both 'its rule'
printf 'for the kiosk' | safix set alice kiosk-code 2>&1 | tee "$work/set"
grep -q 'kiosk is pending, so it cannot read this yet' "$work/set" ||
  fail 'set does not say the pending machine cannot read the value'
committed 'set for a pending machine'
reports safix::check::machine_pending
waiting="$(safix check --json | jq -r '.findings[] | select(.code == "safix::check::machine_pending") | .files[]' || true)"
test "$waiting" = "$(document alice kiosk-code)" || fail 'check does not name the document that waits for the machine'
sed -i "s|pending = true|recipient = \"$(recipient kiosk)\"|" safix/users/kiosk.nix
git commit -qam 'the machine has a key'
reports safix::check::policy_differs safix::check::recipient_drift
safix fix --yes
commit_both 'admit the machine'
clean 'after a machine was admitted'
opened_by kiosk kiosk-code || fail 'the admitted machine cannot open its document'

# ── a recovery key named ──
sed -i 's|set-later = { };|set-later.recoverableBy = [ "paper" ];|' safix/users/alice.nix
git commit -qam 'the paper key recovers it'
reports safix::check::policy_differs safix::check::unclaimed_value safix::check::valueless_name
left="$(safix check --json | jq -c '.findings[] | select(.code == "safix::check::unclaimed_value")' || true)"
safix fix --yes
commit_both 'its rule'
store alice set-later 'set after the move'
sops unset "$SAFIX_VAULT_ROOT/$(jq -r .file <<<"$left")" "[\"$(jq -r .key <<<"$left")\"]"
commit_both 'the copy it left goes'
clean 'after a recovery key was named'
opened_by paper set-later || fail 'the recovery key does not open its document'
if opened_by paper db-password; then
  fail 'the recovery key opens a document that does not name it'
fi

# ── a recipient added and taken away ──
opens() {
  opened_by spare db-password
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

# ── the naming key rotated ──
git -C "$SAFIX_VAULT_ROOT" ls-files secrets public state | sort >"$work/old-names"
session_key="$(safix get alice session-key)"
session_id="$(safix get alice session-id)"
safix fix --vault-rollback
sed -i "s|namingKey = .*|namingKey = \"$(printf 'another key' | sha256sum | cut -d' ' -f1)\";|" vault.nix
safix fix --yes
commit_both 'rotate the naming key'
test "$(git show --format= --name-only HEAD)" = vault.nix ||
  fail 'the rotation committed more than the key to the fleet'
git -C "$SAFIX_VAULT_ROOT" ls-files secrets public state | sort >"$work/new-names"
test "$(wc -l <"$work/new-names")" = "$(wc -l <"$work/old-names")" || fail 'the rotation lost a file'
test -z "$(comm -12 "$work/old-names" "$work/new-names")" || fail 'a file kept its old name'
clean 'after the naming key was rotated'
holds alice db-password 'written in the vault'
holds alice set-later 'set after the move'
holds alice session-key "$session_key"
holds alice session-id "$session_id"
holds bob team-token 'shared with bob'
holds carol carol-note 'a longer note'
holds dana deploy-key 'a raw age file'
opens_keystore 'after the naming key was rotated'
opened_by kiosk kiosk-code || fail 'the machine cannot open its renamed document'
store alice db-password 'written under the new names'
committed 'set after the rotation'
clean 'after a write under the new names'
names_nothing

# ── values handed on ──
delivered="$(safix run --only db-password alice -- sh -c 'printf %s "$DB_PASSWORD"')"
test "$delivered" = 'written under the new names' || fail 'run delivered another value'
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
holds alice db-password 'written under the new names'
holds alice session-key "$session_key"
holds carol carol-note 'a longer note'
holds dana deploy-key 'a raw age file'
clean 'after leaving the vault'
