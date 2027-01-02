#!/usr/bin/env bash
# Run on a disposable host, or source from boot-distro.sh with its SSH transport.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]

fetch_test() (
    set -euo pipefail
    trap 'echo "fetch fixture stopped at line $LINENO" >&2' ERR
    local guest=${1:-local} ip=127.0.0.1 state=/var/lib/safix store=/run/safix
    local tls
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
    git add safix.toml
    git commit -qm declarations
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    mint() { "$tls" rand -hex 32 | tr -d '\n' | safix set alice token; }
    mint
    sign_installation --machine web
    approve sign --machine standby
    safix bundle --all --output ../base
    cp -R "$PWD" ../sibling
    (cd ../sibling && mint && safix bundle --all --output ../fork)
    mint
    safix bundle --all --output ../live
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
    python3 - <<'PY' &
import http.server, ssl, time
from pathlib import Path

class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.headers.get('Authorization') != 'Bearer ' + Path('access').read_text().strip():
            return self.send_error(401)
        parts = self.path.split('/')
        if len(parts) != 3 or parts[1] != 'web' or parts[2] in ('', '.', '..'):
            return self.send_error(404)
        print('Serving requested bundle file', flush=True)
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

server = http.server.ThreadingHTTPServer(('127.0.0.1', 18443), Server)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.crt', 'key.pem')
server.socket = ctx.wrap_socket(server.socket, server_side=True)
Path('ready').touch()
server.serve_forever()
PY
    server=$!
    trap 'kill "$server"' EXIT
    for _ in {1..15}; do
        [[ -e ready ]] && break
        sleep 1
    done
    [[ -e ready ]]
    echo 'Registering the timer and checking the untrusted certificate'
    machine setup web --generate-key --yes --from "$bootstrap" --trusted-roster "$roster" \
        --fetch "https://$ip:18443" --every 30s --credential-file "$source" --max-age 2h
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
    for _ in {1..60}; do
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
    if [[ $guest != local ]]; then
        PATH="$work:$PATH" safix deploy web --to web
        PATH="$work:$PATH" safix deploy web --to web --status --json | jq -e '.machines[0].status == "current"'
    fi
    cd ..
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
    for mode in base fork wrong partial tampered mixed redirect denied oversize endless; do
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
        privileged cp "$state/fetch.json" "$state/saved"
        privileged cat "$state/saved" | jq '.attempted += 3600' | privileged tee "$state/fetch.json" >/dev/null
        if machine fetch; then exit 1; fi
        machine status --json | jq -e --arg id "$generation" '.fetch.clockError and .fetch.stale and .installation.generation == $id'
        privileged mv "$state/saved" "$state/fetch.json"
    fi
    privileged rm "$source"
    machine remove --yes
)

if [[ $0 == "${BASH_SOURCE[0]}" ]]; then
    source .github/host-ci/sign.sh
    fetch_test
fi
