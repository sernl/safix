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
echo 'export PATH=$root/client/bin:$PATH' > "$root/suite/setup"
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
    printf '[{"id":"mine","name":"%s-backup","title":"%s-backup"}]' "$SAFIX_TEST_MANAGER_RUN" "$SAFIX_TEST_MANAGER_RUN" > "$HOME/items"
    exit "${TEST_STATUS:-0}" ;;
esac
if [[ $1 == --nointeraction ]]; then shift; fi
case "$*" in
  --version) echo 'test client' ;;
  'login --apikey') [[ -z ${BW_MASTER_PASSWORD:-} ]] ;;
  '--raw unlock --passwordfile /dev/stdin')
    [[ -z ${BW_MASTER_PASSWORD:-} && -z ${BW_CLIENTSECRET:-} ]]
    read -r line; [[ -n $line ]]; echo 'simulation' ;;
  'service-account ratelimit') echo 'account read_write 1000 20 980' ;;
  'vault list --format json') echo '[{"id":"vault","name":"SafixTest"}]' ;;
  'list items'|'item list --include-archive --vault vault --format json') cat "$HOME/items" ;;
  'list organizations'|'list folders'|'list items --trash'|'list items --archived') echo '[]' ;;
  'delete item mine --permanent'|'item delete mine --vault vault') echo '[]' > "$HOME/items" ;;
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
  echo '[{"name":"foreign","title":"foreign","id":"other"}]' > "$root/items"
  if run > "$root/result" 2>&1; then exit 1; fi
  grep -q 'Unexpected items' "$root/result"
  grep -q 'foreign' "$root/items"
  echo '[{"name":"safix-123456789-1-00000000-0000-0000-0000-000000000001-backup","title":"safix-123456789-1-00000000-0000-0000-0000-000000000001-backup","id":"older"}]' > "$root/items"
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
SERVICE=bitwarden bash "$script" discard
test ! -e "$root"
