#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
umask 077
work=$(mktemp -d "$HOME/safix-test.XXXXXX")
uid=$(id -u)
account=$(id -un)
if [[ $(uname) == Darwin ]]; then
    runtime=/private/var/run/safix-user-$uid
    sudo "$(command -v safix)" host setup --user-store "$account" --yes
else
    sudo loginctl enable-linger "$account"
    sudo apt-get install -y bubblewrap
    sudo systemctl start "user@$uid.service"
    runtime=/run/user/$uid
    export XDG_RUNTIME_DIR=$runtime
    export DBUS_SESSION_BUS_ADDRESS=unix:path=$runtime/bus
fi
source_dir=$PWD/.github/host-ci
mkdir "$work/repo"
cd "$work/repo"
git init -q
git config user.name fixture
git config user.email fixture@example.invalid
safix host setup alice --user --generate-key --yes
safix host remove --user --yes
export SAFIX_AGE_KEY_FILE=$HOME/.local/state/safix/host/identity.txt
cat >safix.toml <<EOF
[project]
name = "personal"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[profiles.default]
TOKEN = { held_by = "alice", format = "age" }
EOF
git add safix.toml
git commit -qm declare
git clone -q . "$work/scheduled"
cd "$work/scheduled"
git config user.name alice
git config user.email alice@example.invalid
. "$source_dir/rotation-pair.sh"
if sudo "$(command -v safix)" rotate --due --yes 2>"$work/root.err"; then exit 1; fi
grep -F 'as the checkout owner' "$work/root.err" || { cat "$work/root.err" >&2; exit 1; }
before=$(git rev-parse HEAD)
cat >"$work/fail-notify" <<'SH'
#!/bin/sh
cat >"$1"
exit 1
SH
chmod +x "$work/fail-notify"
staging=()
if [[ $(uname) == Darwin ]]; then staging=(--allow-disk-staging); fi
safix host setup alice --user --generate-key --rotate "$PWD" --yes --notify "[\"$work/fail-notify\",\"$work/outcome\"]" ${staging[@]+"${staging[@]}"}
: >"$work/outcome"
if [[ $(uname) == Darwin ]]; then
    launchctl kickstart "gui/$uid/org.safix.rotate"
    for _ in {1..30}; do
        if [[ -s $work/outcome ]]; then break; fi
        sleep 1
    done
else
    if systemctl --user start safix-rotate.service; then exit 1; fi
fi
jq -e '.state == "failed" and .next == "safix rotate --due"' "$work/outcome"
jq -e '([.entries[].name] | sort) == ["broken", "good"]' "$work/outcome"
[[ $(git rev-parse HEAD) != "$before" ]]
git ls-files --error-unmatch ':(glob)**/good.stamps'
if git ls-files --error-unmatch ':(glob)**/broken.stamps' 2>/dev/null; then exit 1; fi
safix get alice good | grep -qE '^[[:xdigit:]]+$'
safix rotate --due --dry-run --json | jq -e '[.upcoming[].name] == ["good"] and [.due[].name] == ["broken"]'
cd "$work/repo"
for attempt in first second; do
    openssl rand -hex 32 | tr -d '\n' | safix set alice token
    safix bundle alice --user --output "$work/$attempt"
    safix host update --user --from "$work/$attempt"
    safix get alice token | cmp - "$runtime/safix/token"
done
safix host rollback --user
if safix get alice token | cmp -s - "$runtime/safix/token"; then exit 1; fi
safix host rollback --user
sign_installation --user alice
safix bundle alice --user --output "$work/signed"
initial_roster=$roster
SAFIX_TRUSTED_ROSTER="$roster" approve host trust --user --from "$work/repo"
safix get alice token | cmp - "$runtime/safix/token"
openssl rand -hex 32 | tr -d '\n' | safix set alice token
safix bundle alice --user --output "$work/rotated"
safix host update --user --from "$work/rotated"
safix host rollback --user
if safix get alice token | cmp -s - "$runtime/safix/token"; then exit 1; fi
safix host rollback --user
for old in first signed; do
    if safix host update --user --from "$work/$old"; then exit 1; fi
    safix get alice token | cmp - "$runtime/safix/token"
done
rm "$runtime/safix/token"
if [[ $(uname) == Darwin ]]; then
    launchctl print "gui/$uid/org.safix.rotate" >/dev/null
    launchctl kickstart "gui/$uid/org.safix.install"
    for _ in {1..20}; do
        if [[ -s $runtime/safix/token ]]; then break; fi
        sleep 1
    done
else
    systemctl --user is-enabled safix-rotate.timer
    systemctl --user is-active safix-rotate.timer
    systemctl --user restart safix.service
fi
safix get alice token | cmp - "$runtime/safix/token"
if safix host trust --user --forget; then exit 1; fi
state=${SAFIX_AGE_KEY_FILE%/*}
printf '{' >"$state/journal.tmp"
safix host boot --user
safix get alice token | cmp - "$runtime/safix/token"
if safix host update --user --from "$work/first"; then exit 1; fi
approve host trust --user --forget
safix host boot --user
safix get alice token | cmp - "$runtime/safix/token"
safix host update --user --from "$work/first"
if [[ $(uname) == Linux ]]; then
    mkdir -p "$work/scale/repo"
    cd "$work/scale/repo"
    git init -q
    git config user.name fixture
    git config user.email test@example.invalid
    age-keygen -y "$SAFIX_AGE_KEY_FILE" >../recipient
    cat >safix.toml <<EOF
[project]
name = "scale"
revision = "1.0"
[users.alice]
recipient = "$(<../recipient)"
[profiles.default]
EOF
    mkdir -p secrets/safix/users/alice
    for n in {1..200}; do
        printf 'DOCUMENT%d = { held_by = "alice", format = "age" }\n' "$n" >>safix.toml
        openssl rand -hex 16 | age -R ../recipient >"secrets/safix/users/alice/document$n.age"
    done
    git add -A
    git commit -qm 'declare 200 documents'
    sign_installation --user alice
    safix bundle alice --user --output ../bundle
    safix host trust --user --from ../bundle --trusted-roster "$roster"
    safix host update --user --from ../bundle
    python3 - <<'PY'
import hashlib, json, os, pathlib, subprocess, time

directory = pathlib.Path('../bundle')
header = directory / 'bundle.json'
bundle = json.loads(header.read_bytes())
proof = bundle['proof']
assert len(proof['statements']) == 200

def host(verb, *args, check=True):
    return subprocess.run(['safix', 'host', verb, '--user', *args], check=check)

def measure(versions):
    size = sum(path.stat().st_size for path in directory.iterdir())
    print(f'200 signed documents, {versions} versions: {size} bytes')
    # Status verifies the accepted bundle and stops before decryption.
    for verb in ('status', 'boot'):
        start = time.monotonic()
        host(verb)
        print(f'200 signed documents, {versions} versions: {verb} {time.monotonic() - start:.3f} s')

measure(1)
# Reapprove the same bytes with a linear history, skipping 48 deliveries.
ancestors = {}
for name, current in proof['statements'].items():
    body = json.loads(current.splitlines()[0])
    for _ in range(49):
        digest = hashlib.sha256(current.encode()).hexdigest()
        ancestors[digest] = current
        body['serial'] += 1
        body['parents'] = [digest]
        data = json.dumps(body, separators=(',', ':'), ensure_ascii=False) + '\n'
        signature = subprocess.run([
            'ssh-keygen', '-Y', 'sign', '-q', '-n', 'safix-statement@safix',
            '-f', os.environ['SAFIX_SIGNING_KEY'],
        ], input=data, text=True, stdout=subprocess.PIPE, check=True)
        current = data + signature.stdout
    proof['statements'][name] = current
header.write_bytes(json.dumps(bundle, indent=2, ensure_ascii=False).encode())
assert host('update', '--from', directory, check=False).returncode != 0
host('boot')
proof['ancestors'] = dict(sorted(ancestors.items()))
header.write_bytes(json.dumps(bundle, indent=2, ensure_ascii=False).encode())
host('update', '--from', directory)
measure(50)
PY
    safix get alice document200 | cmp - "$runtime/safix/document200"
fi
safix host remove --user --yes
[[ ! -L $runtime/safix && ! -d $runtime/safix.d && -f $SAFIX_AGE_KEY_FILE ]]
cd "$work/repo"
setup=(host setup alice --user --generate-key --from "$work/rotated" --yes)
if safix "${setup[@]}"; then exit 1; fi
safix "${setup[@]}" --trusted-roster "$initial_roster"
if safix host update --user --from "$work/first"; then exit 1; fi
# At login the service and a person can install at the same moment.
pids=()
for _ in {1..5}; do
    safix host boot --user &
    pids+=("$!")
done
safix host update --user --from "$work/repo"
for pid in "${pids[@]}"; do wait "$pid"; done
safix host boot --user
safix get alice token | cmp - "$runtime/safix/token"
safix host remove --user --yes
[[ ! -L $runtime/safix && ! -d $runtime/safix.d && -f $SAFIX_AGE_KEY_FILE ]]
if [[ $(uname) == Darwin ]]; then
    sudo "$(command -v safix)" host remove --user-store "$account" --yes
    [[ ! -d $runtime ]]
fi
