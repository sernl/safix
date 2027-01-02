#!/usr/bin/env bash
# Run on a disposable host, or source from boot-distro.sh with its SSH transport.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]

# Reset only the disposable VM, after the journal is durable but before publication.
interrupt_publication() {
    local before transfer
    before=$(remote cat /proc/sys/kernel/random/boot_id)
    remote sh -se <<'EOF'
test -f /root/safix-ci-guest
systemctl stop safix-fetch.timer
mv /usr/local/bin/sops /usr/local/bin/sops.saved
cat >/usr/local/bin/sops <<'SCRIPT'
#!/bin/sh
if test -e /run/cut-on-publication && test -e /var/lib/safix/next.json; then
    touch /run/publishing
    sleep 60
    exit 1
fi
exec /usr/local/bin/sops.saved "$@"
SCRIPT
chmod 755 /usr/local/bin/sops
touch /run/cut-on-publication
sync
EOF
    printf next >mode
    # A hard reset leaves the old TCP connection half open in QEMU's forwarder.
    (options+=(-o ServerAliveInterval=5 -o ServerAliveCountMax=2); remote safix host fetch) &
    transfer=$!
    ready test -e /run/publishing
    printf denied >mode
    python3 - "$work/monitor.sock" <<'PY'
import json, socket, sys
with socket.socket(socket.AF_UNIX) as monitor:
    monitor.settimeout(5)
    monitor.connect(sys.argv[1])
    messages = monitor.makefile('rb')
    assert 'QMP' in json.loads(messages.readline())
    for command in ('qmp_capabilities', 'system_reset'):
        monitor.sendall(json.dumps({'execute': command}).encode() + b'\n')
        reply = json.loads(messages.readline())
        while 'event' in reply:
            reply = json.loads(messages.readline())
        assert 'return' in reply, reply
PY
    if wait "$transfer"; then exit 1; fi
    ready systemctl is-active safix.service
    [[ $(remote cat /proc/sys/kernel/random/boot_id) != "$before" ]]
    remote mv /usr/local/bin/sops.saved /usr/local/bin/sops
    remote test ! -e /var/lib/safix/next.json
    machine status --json | jq -e --argjson old "$1" '.installation.entries == $old.installation.entries'
    (cd repo && safix get alice token | remote cmp -s - /run/safix/token)
    printf next >mode
    machine fetch
    (cd successor && safix get alice token | remote cmp -s - /run/safix/token)
}

boot_without_writes() {
    local cli=$1 mode
    for mode in readonly full; do
        echo "Booting with $mode state: $cli"
        remote unshare --mount sh -eu -s -- "$cli" "$mode" <<'EOF'
state=/var/lib/safix
if [ "$2" = readonly ]; then
    mount --bind "$state" "$state"
    mount -o remount,bind,ro "$state"
else
    mount -t tmpfs -o size=8M,mode=0700 tmpfs /mnt
    cp -a "$state"/. /mnt/
    mount --bind /mnt "$state"
    # Hold the receipt block after unlink so bookkeeping cannot reclaim it.
    if [ -f "$state/installation.json" ]; then exec 3<"$state/installation.json"; fi
    dd if=/dev/zero of=/mnt/fill bs=4096 count=2048 status=none || :
fi
if echo x >"$state/probe"; then exit 1; fi
test -L /run/safix
unlink /run/safix
if [ "$1" = /opt/released/safix ] && [ "$2" = readonly ]; then
    # The release installed the file, then failed unlinking an absent journal.
    if "$1" host boot 2>/run/released-error; then exit 1; fi
    grep -F 'next.json: Read-only' /run/released-error
else
    "$1" host boot
fi
test -s /run/safix/token
if [ "$1" = safix ]; then
    "$1" host status --json | jq -e '.installation == null'
fi
EOF
        safix get alice token | remote cmp -s - /run/safix/token
    done
}

fetch_test() (
    set -euo pipefail
    trap 'echo "fetch fixture stopped at line $LINENO" >&2' ERR
    local guest=${1:-local} ip=127.0.0.1 state=/var/lib/safix store=/run/safix
    local tls python
    python=$(command -v python3)
    tls=$(command -v openssl)
    local scratch source server bootstrap
    scratch=$(mktemp -d)
    cd "$scratch"
    umask 077
    if [[ $guest == local ]]; then
        export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
        if [[ $(uname) == Darwin ]]; then
            state=/var/db/safix
            store=/var/run/safix
        fi
        privileged() { sudo "$@"; }
        machine() { privileged env PATH="$PATH" "$(command -v safix)" host "$@"; }
        bootstrap="$scratch/base/web"
    else
        ip=10.0.2.2
        privileged() { remote "$@"; }
        machine() { remote safix host "$@"; }
        bootstrap=base/web
    fi
    machine setup web --generate-key --yes
    local recipient
    if [[ $guest == local ]]; then
        recipient=$(privileged "$(command -v age-keygen)" -y "$state/identity.txt")
    else
        recipient=$(privileged age-keygen -y "$state/identity.txt")
    fi
    machine remove --yes
    export SAFIX_AGE_KEY_FILE=$scratch/operator.txt
    age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
    age-keygen -o "$scratch/standby.txt" 2>/dev/null
    mkdir repo
    cd repo
    git init -q
    git config user.name test
    git config user.email test@example.invalid
    cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[machines.web]
recipient = "$recipient"
[machines.standby]
recipient = "$(age-keygen -y "$scratch/standby.txt")"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web", "standby"] }
EOF
    if [[ ${SAFIX_BULK:-} == yes ]]; then
        for i in {1..300}; do
            printf 'ITEM%s = { held_by = "alice", shared_with = ["web"], format = "age" }\n' "$i" >>safix.toml
        done
    fi
    git add safix.toml
    git commit -qm declarations
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    mint() { "$tls" rand -hex 32 | tr -d '\n' | safix set alice token; }
    mint
    if [[ $guest == debian ]]; then
        safix bundle web --output ../unsigned
        scp "${options[@]}" -P 2222 -r ../unsigned tester@127.0.0.1:
        remote /opt/released/safix host setup web --generate-key --yes
        remote /opt/released/safix host update --from unsigned
        boot_without_writes /opt/released/safix
        remote /opt/released/safix host remove --yes
    fi
    if [[ ${SAFIX_BULK:-} == yes ]]; then
        "$python" -c 'import secrets
for i in range(1,301): print(f"ITEM{i}={secrets.token_hex(24)}")' | safix import --yes alice -
    fi
    sign_installation --machine web
    approve sign --machine standby
    safix bundle --all --output ../base
    if [[ ${SAFIX_BULK:-} == yes ]]; then
        cp -R ../base ../live
        touch ../slow
    else
    cp -R "$PWD" ../sibling
    extend_roster() {
        ssh-keygen -t ed25519 -q -N '' -f "../$1"
        printf '\n[signing.signers.%s]\nkey = "%s"\ndirectories = ["internal"]\n' "$1" "$(cat "../$1.pub")" >>safix.toml
        git commit -qam 'add scoped signer'
        printf 'yes\n' | safix sign --roster
    }
    (cd ../sibling && extend_roster bob && mint && safix bundle --all --output ../fork)
    extend_roster carol
    cp -R "$PWD" ../divergent
    (cd ../divergent && mint && safix bundle --all --output ../parallel)
    mint
    safix bundle --all --output ../live
    fi
    cd ..
    cat >cert.conf <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = safix-ci.invalid
[ext]
subjectAltName = IP:$ip
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign
extendedKeyUsage = serverAuth
EOF
    echo 'Issuing the disposable HTTPS certificate'
    "$tls" req -config cert.conf -x509 -newkey rsa:2048 -nodes -days 1 -keyout key.pem -out cert.crt
    "$tls" rand -hex 24 >access
    if [[ $guest != local ]]; then
        scp -F /dev/null -i "$work/guest" -o BatchMode=yes -o IdentitiesOnly=yes -o "UserKnownHostsFile=$work/known" -o StrictHostKeyChecking=yes -P 2222 -r base access cert.crt tester@127.0.0.1:
        privileged install -m 600 access /root/safix-credential
        source=/root/safix-credential
    else
        source=$state/credential
        privileged install -d -m 700 "$state"
        privileged install -m 600 access "$source"
    fi
    "$python" -u - <<'PY' &
import http.server, socketserver, ssl, time
from pathlib import Path

class Fixture(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.headers.get('Authorization') != 'Bearer ' + Path('access').read_text().strip():
            return self.send_error(401)
        parts = self.path.split('/')
        if len(parts) != 3 or parts[1] != 'web' or parts[2] in ('', '.', '..'):
            return self.send_error(404)
        with open('requests', 'a') as log:
            print(parts[2], file=log)
        if Path('slow').exists():
            time.sleep(0.22)
        mode = Path('mode').read_text() if Path('mode').exists() else 'live'
        if mode == 'denied':
            return self.send_error(403)
        if mode == 'oversize':
            self.send_response(200)
            self.send_header('Content-Length', str(2**30))
            return self.end_headers()
        if mode == 'redirect':
            self.send_response(302)
            self.send_header('Location', '/web/bundle.json')
            self.send_header('Content-Length', '0')
            return self.end_headers()
        if mode == 'endless':
            self.send_response(200)
            self.end_headers()
            for _ in range(40):
                self.wfile.write(b'x')
                time.sleep(1)
            return
        path = Path(mode, 'web', parts[2])
        if not path.is_file():
            return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Length', str(path.stat().st_size))
        self.end_headers()
        self.wfile.write(path.read_bytes())

server = Fixture(('127.0.0.1', 18443), Server)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.crt', 'key.pem')
server.socket = ctx.wrap_socket(server.socket, server_side=True)
Path('ready').touch()
server.serve_forever()
PY
    server=$!
    trap 'kill "$server"' EXIT
    for _ in {1..30}; do
        [[ -e ready ]] && break
        sleep 1
    done
    [[ -e ready ]]
    local notify=()
    if [[ $guest == local && $(uname) == Linux ]]; then
        cat >alert <<'EOF'
#!/bin/sh
set -eu
safix host status --json >/dev/null
jq -er '.event' >>/var/lib/safix/alerts
EOF
        privileged install -m 700 alert "$state/alert"
        notify=(--notify '["/var/lib/safix/alert"]')
    fi
    echo 'Registering the timer and checking the untrusted certificate'
    machine setup web --generate-key --yes --from "$bootstrap" --trusted-roster "$roster" \
        --fetch "https://$ip:18443" --every 5m --credential-file "$source" --max-age 2h "${notify[@]}" || {
        if [[ $guest == alpine ]]; then privileged rc-service safix-fetch start; fi
        exit 1
    }
    if machine fetch 2>reason; then exit 1; fi
    grep -F 'certificate verification failed' reason || {
        cat reason
        exit 1
    }
    machine status --json | jq -e '.installation == null and .fetch.record.result == "failed"'
    if [[ $(uname) == Darwin ]]; then
        sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain cert.crt
    elif [[ $guest == fedora ]]; then
        privileged cp cert.crt /etc/pki/ca-trust/source/anchors/safix.crt
        privileged update-ca-trust
    else
        local crt=cert.crt
        if [[ $guest == local ]]; then crt=$scratch/cert.crt; fi
        privileged cp "$crt" /usr/local/share/ca-certificates/safix.crt
        privileged update-ca-certificates
    fi
    if [[ ${SAFIX_BULK:-} == yes ]]; then
        machine fetch
        [[ $(wc -l <requests) -ge 303 ]]
        machine status --json | jq -e '.installation.entries | length == 301'
        (cd repo && safix get alice item300 | privileged cmp -s - "$store/item300")
        : >requests
        machine fetch
        [[ $(wc -l <requests) -eq 2 ]]
        privileged rm "$source" "$state/alert" "$state/alerts"
        machine remove --yes
        exit 0
    fi
    # Advance only the deadline, not the actual clock or trust record.
    privileged cat "$state/fetch.json" | jq '.next = 0' >due
    privileged tee "$state/fetch.json" <due >/dev/null
    for _ in {1..130}; do
        if machine status --json | jq -e '.fetch.record.result == "succeeded"' >/dev/null; then break; fi
        sleep 3
    done
    if ! machine status --json | jq -e '.fetch.ageSeconds != null and (.fetch.stale | not)'; then
        machine status --json | jq '.fetch'
        if [[ $guest != alpine && $(uname) != Darwin ]]; then privileged journalctl -u safix-fetch --no-pager; fi
        machine fetch
        exit 1
    fi
    cd repo
    safix get alice token | privileged cmp -s - "$store/token"
    if [[ $(uname) == Darwin ]]; then
        local work=$scratch
        ssh-keygen -q -t ed25519 -N '' -f "$work/client"
        printf 'Host *\n HostName 127.0.0.1\n IdentityFile %s/client\n UserKnownHostsFile %s/known\n IdentitiesOnly yes\n' "$work" "$work" >"$work/base-config"
        mac_receiver "$work" "$work/base-config"
        trap 'sudo kill "$(sudo cat "$work/pid")"; kill "$server"' EXIT
        printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/base-config" "$@"\n' "$work" >"$work/ssh"
        chmod 700 "$work/ssh"
    fi
    if [[ $guest != local || $(uname) == Darwin ]]; then
        PATH="$work:$PATH" safix deploy web --to web
        machine fetch &
        local concurrent=$!
        PATH="$work:$PATH" safix deploy web --to web
        wait "$concurrent"
        safix get alice token | privileged cmp -s - "$store/token"
        PATH="$work:$PATH" safix deploy web --to web --status --json | jq -e '.machines[0].status == "current"'
    fi
    cd ..
    : >requests
    machine fetch
    [[ $(wc -l <requests) -eq 2 ]]
    local generation
    generation=$(machine status --json | jq -er '.installation.generation')
    cp -R live partial
    rm partial/web/manifest.json
    cp -R live tampered
    printf 'x' >>tampered/web/manifest.json
    cp -R live mixed
    cp base/web/bundle.json mixed/web/
    mkdir wrong
    cp -R live/standby wrong/web
    for mode in base fork parallel wrong partial tampered mixed redirect denied oversize endless; do
        printf %s "$mode" >mode
        if machine fetch 2>reason; then exit 1; fi
        case $mode in
            wrong) grep -F 'bundle machine' reason ;;
            partial) grep -F 'file not found' reason ;;
            denied) grep -F 'access denied' reason ;;
            redirect) grep -F 'redirect refused' reason ;;
            oversize) grep -F 'response exceeds' reason ;;
            endless) grep -F 'timed out' reason ;;
        esac
        machine status --json | jq -e --arg id "$generation" '.installation.generation == $id and .fetch.record.result == "failed"'
    done
    if [[ $guest == local && $(uname) == Linux ]]; then
        privileged cat "$state/fetch.json" | jq '.success -= 8000' >due
        privileged tee "$state/fetch.json" <due >/dev/null
        machine fetch --due
        if machine fetch; then exit 1; fi
        machine fetch --due
    fi
    rm mode
    machine fetch &
    local other=$!
    machine fetch
    wait "$other"
    machine status --json | jq -e --arg id "$generation" '.installation.generation == $id and .fetch.record.failures == 0'
    if [[ $guest == local && $(uname) == Linux ]]; then
        sudo unshare --mount bash -eu -s -- "$state" <<'EOF'
mount -t tmpfs -o size=8M,mode=0700 tmpfs /mnt
cp -a "$1"/. /mnt/
mount --bind /mnt "$1"
dd if=/dev/zero of=/mnt/fill bs=4096 count=2048 status=none || :
if safix host fetch; then exit 1; fi
EOF
        machine status --json | jq -e --arg id "$generation" '.installation.generation == $id'
        privileged cat "$state/alerts" | diff -u <(printf 'failure\nrecovery\nfailure\nstale\nrecovery\n') -
        privileged cat "$state/fetch.json" | jq '.attempted += 3600 | .next += 3600 | .success += 3600' >due
        privileged tee "$state/fetch.json" <due >/dev/null
        machine status --json | jq -e '.fetch.clockError and .fetch.stale'
        machine fetch --due 2>clock
        grep -F 'clock moved backwards' clock
        machine status --json | jq -e --arg id "$generation" '(.fetch.clockError | not) and (.fetch.stale | not) and .installation.generation == $id'
        machine fetch --due 2>clock
        if grep -F 'clock moved backwards' clock; then exit 1; fi
        privileged rm "$state/alert" "$state/alerts"
    fi
    if [[ $guest == debian ]]; then
        local since
        since=$(machine status --json | jq -er '.installation.evidence[].since')
        privileged mv /usr/local/bin/sops /usr/local/bin/sops.missing
        if machine boot; then exit 1; fi
        machine status --json | jq -e '.installation == null and .lastAttempt.result == "failed"'
        privileged mv /usr/local/bin/sops.missing /usr/local/bin/sops
        machine boot
        machine status --json | jq -e --arg since "$since" '.installation.evidence[].since != $since'
        (cd repo && boot_without_writes safix)
        machine boot
        cp -R repo successor
        (cd successor && mint && safix bundle --all --output ../next)
        interrupt_publication "$(machine status --json)"
        cp -R successor rejected
        (
            cd rejected
            printf '\n[machines.web.templates.env]\ncontent = "TOKEN=<safix:token>"\nrestart_units = ["unavailable.service"]\n' >>safix.toml
            git commit -qam 'require a restart'
            approve sign --machine web
            safix bundle --all --output ../broken
            if PATH="$work:$PATH" safix deploy web --to web --rollback-on-failure; then exit 1; fi
        )
        printf broken >mode
        machine status --json | jq -e '.rejected != null'
        privileged cat "$state/fetch.json" | jq '.next = 0' >due
        privileged tee "$state/fetch.json" <due >/dev/null
        if machine fetch --due 2>reason; then exit 1; fi
        grep -F 'failed a protected deployment' reason
        (cd successor && safix get alice token | remote cmp -s - /run/safix/token)
    fi
    privileged rm "$source"
    machine remove --yes
)

if [[ $0 == "${BASH_SOURCE[0]}" ]]; then
    source .github/host-ci/sign.sh
    source .github/host-ci/mac-receiver.sh
    fetch_test
fi
