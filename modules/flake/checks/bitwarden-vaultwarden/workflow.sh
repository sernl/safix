#!/usr/bin/env bash
# Run on a disposable Linux runner. None of the paths below resolve a vendor CLI.
set -euo pipefail
script=$PWD/.github/password-managers.sh
export GITHUB_RUN_ID=123456789 GITHUB_RUN_ATTEMPT=$$
root=/dev/shm/safix-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT
bin=$(mktemp -d)
trap 'rm -rf -- "$bin" "$root"' EXIT
mkdir -m700 "$root" "$root/suite"
mkdir "$bin/bin"
ln -s "$bin" "$root/client"
echo "export PATH=$root/client/bin:\$PATH" > "$root/suite/setup"
cat > "$bin/bin/double" <<'DOUBLE'
#!/usr/bin/env bash
set -eu
echo "${0##*/} ${1:-} ${2:-}" >> "$HOME/calls"
case ${0##*/} in
  bitwarden|onepassword_path)
    printf 'STORE\t%s\tchange\tlinux\tpass\n' "$SERVICE"
    if [[ ${TEST_STATUS:-0} == 1 ]]; then
      printf 'safix::onepassword_command_failed\nSTORE\t%s\tcreate\tlinux\tFAIL\n' "$SERVICE"
      printf 'safix::do-not-log\nSTORE\t%s\taborted\tlinux\tFAIL\n' "$SERVICE"
      printf 'STORE\t%s\tpasskey\tlinux\tFAIL\tprivate-detail\n' "$SERVICE"
    fi
    echo 'do-not-log'
    printf '[{"id":"mine","name":"%s-backup","title":"%s-backup","vault":{"id":"vault"}}]' "$SAFIX_TEST_MANAGER_RUN" "$SAFIX_TEST_MANAGER_RUN" > "$HOME/items"
    if [[ ${WITH_FIELDS:-} == yes ]]; then
      jq '.[].fields = [{value:"private-detail"}]' "$HOME/items" > "$HOME/changed"
      mv "$HOME/changed" "$HOME/items"
    fi
    exit "${TEST_STATUS:-0}" ;;
esac
if [[ $1 == --nointeraction ]]; then shift; fi
case "$*" in
  --version) echo 'test client' ;;
  'login --apikey') [[ -z ${BW_MASTER_PASSWORD:-} ]] ;;
  '--raw unlock --passwordfile /dev/stdin')
    [[ -z ${BW_MASTER_PASSWORD:-} && -z ${BW_CLIENTSECRET:-} ]]
    read -r line; [[ -n $line ]]; echo 'simulation' ;;
  'service-account ratelimit')
    echo 'TYPE ACTION LIMIT USED REMAINING RESET'
    row() { echo "$1 $2 $3 $(( $3 - $4 )) $4 23 hours from now"; }
    row account read_write 1000 "${DAILY:-980}"
    row token read 1000 "${READS:-990}"
    case ${FORMAT:-normal} in
      missing) ;;
      changed) echo 'token write 100 0 private-detail N/A' ;;
      *) row token write 100 "${WRITES:-100}" ;;
    esac ;;
  'vault list --format json') echo '[{"id":"vault","name":"SafixTest"}]' ;;
  'list items'|'item list --include-archive --vault vault --format json') cat "$HOME/items" ;;
  'list items --archived')
    if [[ ${ARCHIVED:-} == yes ]]; then echo '[{"id":"archived"}]'; else cat "$HOME/items"; fi ;;
  'list organizations'|'list folders'|'list items --trash') echo '[]' ;;
  'delete item mine --permanent') echo '[]' > "$HOME/items" ;;
  'item delete '* )
    [[ $4 == --vault && $5 == vault && $3 != "${INTERRUPT:-}" ]] || exit 1
    jq --arg id "$3" 'map(select(.id != $id))' "$HOME/items" > "$HOME/kept"
    mv "$HOME/kept" "$HOME/items" ;;
  'sync'|'logout') ;;
  *) exit 1 ;;
esac
DOUBLE
chmod +x "$bin/bin/double"
for name in bw op bitwarden onepassword_path; do ln -s double "$bin/bin/$name"; done

export SERVICE=bitwarden
refused() {
  if bash "$script" "$1" > "$root/result" 2>&1; then exit 1; fi
  grep -Fxq "::error::Set $2 in the protected password-manager-tests environment before running this service." "$root/result"
  test ! -f "$root/calls"
}
BW_CLIENTSECRET=fixture HAS_MASTER_PASSWORD=true refused login BW_CLIENTID
BW_CLIENTID=user.fixture HAS_MASTER_PASSWORD=true refused login BW_CLIENTSECRET
BW_CLIENTID=user.fixture BW_CLIENTSECRET=fixture HAS_MASTER_PASSWORD=false refused login BW_MASTER_PASSWORD
refused test BW_MASTER_PASSWORD
SERVICE=1password refused test OP_SERVICE_ACCOUNT_TOKEN
BW_CLIENTID=user.fixture BW_CLIENTSECRET=fixture HAS_MASTER_PASSWORD=true bash "$script" login
for SERVICE in bitwarden 1password; do
  run() {
    if [[ $SERVICE == bitwarden ]]; then
      BW_MASTER_PASSWORD=fixture bash "$script" test
    else
      OP_SERVICE_ACCOUNT_TOKEN=fixture bash "$script" test
    fi
  }
  echo '[{"name":"foreign","title":"foreign","id":"other","vault":{"id":"vault"}}]' > "$root/items"
  if run > "$root/result" 2>&1; then exit 1; fi
  grep -q 'Unexpected items' "$root/result"
  grep -q 'foreign' "$root/items"
  echo '[{"name":"safix-123456789-1-00000000-0000-0000-0000-000000000001-backup","title":"safix-123456789-1-00000000-0000-0000-0000-000000000001-backup","id":"older","vault":{"id":"vault"}}]' > "$root/items"
  if [[ $SERVICE == bitwarden ]]; then
    if ARCHIVED=yes run > "$root/result" 2>&1; then exit 1; fi
    grep -q 'Empty Bitwarden --archived' "$root/result"
  fi
  run > "$root/result" 2>&1
  grep -q 'Earlier attempts' "$root/result"
  grep -qx 'change pass' "$root/result"
  if grep -q 'do-not-log' "$root/result"; then exit 1; fi
  grep -Fxq '[]' "$root/items"
  if TEST_STATUS=1 run > "$root/result" 2>&1; then exit 1; fi
  grep -Fxq 'create FAIL safix::onepassword_command_failed' "$root/result"
  grep -Fxq 'aborted FAIL' "$root/result"
  if grep -Eq 'do-not-log|private-detail' "$root/result"; then exit 1; fi
  grep -Fxq '[]' "$root/items"
done

SERVICE=1password
if WITH_FIELDS=yes run > "$root/result" 2>&1; then exit 1; fi
grep -Fq 'Item list returned fields' "$root/result"
if grep -Fq 'private-detail' "$root/result"; then exit 1; fi
grep -Fxq '[]' "$root/items"
refuse_service() {
  : > "$root/calls"
  if run > "$root/result" 2>&1; then exit 1; fi
  grep -Fq "$1" "$root/result"
  if grep -Eq 'onepassword_path|op item delete' "$root/calls" || grep -Fq 'private-detail' "$root/result"; then exit 1; fi
}
DAILY=599 refuse_service '23 hours from now'
READS=569 refuse_service '23 hours from now'
WRITES=29 refuse_service '23 hours from now'
FORMAT=missing refuse_service 'Cannot read'
FORMAT=changed refuse_service 'Cannot read'
DAILY=600 READS=570 WRITES=30 run > "$root/result" 2>&1
grep -Fq 'daily usage before: 400/1000' "$root/result"
grep -Fq 'daily usage after: 400/1000' "$root/result"
export CLEANUP_RUN_ID=123
leftovers() {
  jq -nc --argjson ids "$1" '[ $ids[] as $id | {id: $id, vault: {id: "vault"},
      title: ("safix-" + (if $id == "other" then "1234" else "123" end) + "-2-00000000-0000-0000-0000-000000000001-" + (if $id == "second" then "two-way" else "backup" end))} ]' > "$root/items"
}
leftovers '["first", "second", "other"]'
CLEANUP_RUN_ID='123.*' refuse_service 'Invalid cleanup'
WRITES=1 refuse_service '23 hours from now'
jq '.[1].title = "private-detail"' "$root/items" > "$root/mixed"
mv "$root/mixed" "$root/items"
refuse_service 'Unexpected items'
leftovers '["first", "second", "other"]'
jq '.[1].vault.id = "another"' "$root/items" > "$root/mixed"
mv "$root/mixed" "$root/items"
refuse_service 'Cannot inventory'
leftovers '["first", "second", "other"]'
if INTERRUPT=second run > "$root/result" 2>&1; then exit 1; fi
grep -Fq 'Cleanup failed' "$root/result"
jq -e 'map(.id) == ["second", "other"]' "$root/items" >/dev/null
DAILY=20 READS=18 WRITES=1 run > "$root/result" 2>&1
grep -Fq 'Remaining run: 1234' "$root/result"
run > "$root/result" 2>&1
jq -e 'map(.id) == ["other"]' "$root/items" >/dev/null
if grep -Fq 'onepassword_path' "$root/calls"; then exit 1; fi
unset CLEANUP_RUN_ID
SERVICE=bitwarden bash "$script" discard
test ! -e "$root"
