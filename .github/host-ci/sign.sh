#!/usr/bin/env bash
# Source only inside a disposable host test with its own Git project and keys.
[[ ${SAFIX_HOST_CI:-} == disposable ]]
approve() {
    python3 - "$@" <<'PY'
import errno, os, pty, sys

pid, terminal = pty.fork()
if not pid:
    os.execvp("safix", ["safix", *sys.argv[1:]])
output = b""
answered = False
while True:
    try:
        chunk = os.read(terminal, 4096)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
        break
    if not chunk:
        break
    output += chunk
    if b"[y/N] " in output:
        if answered:
            raise SystemExit("unexpected second confirmation")
        os.write(terminal, b"yes\n")
        answered = True
        output = b""
if os.waitpid(pid, 0)[1] or not answered:
    sys.stderr.buffer.write(output)
    raise SystemExit("installation approval failed")
PY
}

sign_installation() {
    safix fix --yes
    git add -A
    git commit -qm 'record age recipients' --allow-empty
    export SAFIX_SIGNING_KEY="$PWD/../ci-signer"
    ssh-keygen -t ed25519 -q -N '' -f "$SAFIX_SIGNING_KEY"
    python3 - "$SAFIX_SIGNING_KEY.pub" <<'PY'
import pathlib, sys

source = pathlib.Path("safix.toml")
key = pathlib.Path(sys.argv[1]).read_text().strip()
text = source.read_text().replace("[users.alice]\n", f'[users.alice]\nsigning_key = "{key}"\n')
source.write_text(text + "\n[signing]\nrequired = true\n")
PY
    git commit -qam 'declare signing'
    printf 'yes\n' | safix sign --adopt
    approve sign "$@"
    roster=$(shasum -a 256 .safix/roster | cut -d ' ' -f1)
    export roster
}
