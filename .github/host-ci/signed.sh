#!/usr/bin/env bash
# Extend the system lifecycle with the same live store and verifier on both platforms.
[[ ${SAFIX_HOST_CI:-} == disposable ]]
set -euo pipefail

refuse_update() {
    local refusal
    if refusal=$(machine update --from "${work:?}/$1" 2>&1); then
        echo "Unexpectedly installed $1" >&2
        exit 1
    fi
    if [[ $1 != blob ]]; then
        grep -F 'safix::signing_refused' <<<"$refusal" || { printf '%s\n' "$refusal" >&2; exit 1; }
    fi
    verify
}

signed_lifecycle() {
    local work=$1 state=$2 store=$3
    age-keygen -o "$work/standby.txt"
    printf '\n[machines.standby]\nrecipient = "%s"\n' "$(age-keygen -y "$work/standby.txt")" >>safix.toml
    git commit -qam 'declare second machine'
    mkdir "$work/other"
    cp -R "$PWD" "$work/other/repo"
    (
        cd "$work/other/repo"
        sign_installation --machine web
        safix bundle web --output "$work/unrelated"
    )
    sign_installation --machine web
    safix bundle web --output "$work/signed"
    if machine trust --from "$work/signed" --trusted-roster "$(printf '%064d' 0)"; then exit 1; fi
    sudo sh -c 'printf "{" >"$1/journal.tmp"' _ "$state"
    machine boot
    verify
    machine trust --from "$work/signed" --trusted-roster "${roster:?}"
    machine boot
    verify
    refuse_update first
    machine update --from "$work/signed"
    if machine rollback; then exit 1; fi
    verify
    cp -R "$PWD" "$work/fork"
    (
        cd "$work/fork"
        mint
        safix bundle web --output "$work/sibling"
    )
    mint
    safix bundle web --output "$work/rotated"
    sudo cp "$state/index.json" "$work/pre-update"
    sudo sh -c 'printf "{" >"$1/journal.tmp"' _ "$state"
    machine boot
    if safix get alice token | sudo cmp -s - "$store/token"; then exit 1; fi
    machine update --from "$work/rotated"
    sudo mv "$state/index.json" "$state/next.json"
    sudo cp "$work/pre-update" "$state/index.json"
    machine boot
    sudo test ! -e "$state/next.json"
    if safix get alice token | sudo cmp -s - "$store/token"; then exit 1; fi
    if [[ $(uname) == Linux ]]; then
        PATH="$work:$PATH" safix deploy web --to safix-loop
    else
        machine update --from "$work/rotated"
    fi
    machine boot
    verify
    approve sign --machine standby
    git diff-tree --no-commit-id --name-only -r HEAD -- .safix/plans | xargs -n1 cat >"$work/standby-plan"
    python3 - "$work" <<'PY'
import hashlib, json, pathlib, shutil, sys

root = pathlib.Path(sys.argv[1])
for change in ("destination", "template", "unit", "command", "target", "recipient", "document", "blob"):
    directory = root / change
    shutil.copytree(root / "rotated", directory)
    header = directory / "bundle.json"
    manifest = directory / "manifest.json"
    bundle = json.loads(header.read_bytes())
    plan = json.loads(manifest.read_bytes())
    token = next(s for s in plan["secrets"] if s["name"] == "token")
    if change == "destination":
        token["path"] = "/run/safix-unauthorized"
    elif change == "template":
        plan["templates"][0]["content"] += " changed"
    elif change == "unit":
        token["restartUnits"] = ["unexpected.service"]
    elif change == "command":
        plan["ageSshKeyCommand"] = ["/usr/bin/false"]
    elif change == "target":
        bundle["proof"]["plan"] = (root / "standby-plan").read_text()
    elif change == "recipient":
        bundle["recipient"] = None
    elif change == "document":
        previous = json.loads((root / "signed/manifest.json").read_bytes())
        old = next(s for s in previous["secrets"] if s["name"] == "token")
        (directory / token["sopsFile"]).unlink()
        token["sopsFile"] = old["sopsFile"]
        shutil.copy(root / "signed" / token["sopsFile"], directory)
    else:
        with (directory / token["sopsFile"]).open("ab") as out:
            out.write(b" ")
    manifest.write_bytes(json.dumps(plan, indent=2, ensure_ascii=False).encode())
    bundle["manifest_sha256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    header.write_bytes(json.dumps(bundle, indent=2, ensure_ascii=False).encode())
PY
    for change in signed sibling unrelated destination template unit command target recipient document blob; do
        refuse_update "$change"
    done
    machine rollback
    if safix get alice token | sudo cmp -s - "$store/token"; then exit 1; fi
    machine boot
    if machine update --from "$work/signed"; then exit 1; fi
    machine rollback
    verify
    sudo cp "$state/index.json" "$work/selected-signed"
    sudo sh -c 'printf "{" >"$1/journal.tmp"' _ "$state"
    machine boot
    verify
    machine rollback
    sudo mv "$state/index.json" "$state/next.json"
    sudo cp "$work/selected-signed" "$state/index.json"
    machine boot
    sudo test ! -e "$state/next.json"
    verify
    sudo cp "$state/index.json" "$work/pinned"
    sudo sh -c 'printf "{}" >"$1/index.json"' _ "$state"
    if machine boot; then exit 1; fi
    verify
    sudo cp "$work/pinned" "$state/index.json"
    sudo python3 - "$state/index.json" <<'PY'
import json, pathlib, sys
record = pathlib.Path(sys.argv[1])
index = json.loads(record.read_bytes())
index["trust"]["roster"] = "0" * 64
record.write_text(json.dumps(index))
PY
    if machine boot; then exit 1; fi
    verify
    sudo cp "$work/pinned" "$state/index.json"
    printf '\n[machines.web.templates.extra]\ncontent = "<safix:token>"\n' >>safix.toml
    git commit -qam 'install a new template'
    approve sign --machine web
    safix bundle web --output "$work/revised"
    machine update --from "$work/revised"
    refuse_update rotated
    safix get alice token | sudo cmp - "$store/extra"

    ssh-keygen -q -t ed25519 -N '' -f "$work/second-signer"
    cp safix.toml "$work/initial"
    printf '\n[signing.signers.second]\nkey = "%s"\n' "$(cat "$work/second-signer.pub")" >>safix.toml
    git commit -qam 'add signer'
    printf 'yes\n' | safix sign --roster
    SAFIX_SIGNING_KEY="$work/second-signer" mint
    safix bundle web --output "$work/second-signed"
    machine update --from "$work/second-signed"
    verify
    mint
    cp "$work/initial" safix.toml
    git commit -qam 'retire signer'
    printf 'yes\n' | safix sign --roster
    safix bundle web --output "$work/retired"
    machine update --from "$work/retired"
    refuse_update second-signed
    if [[ $(uname) == Darwin ]]; then
        sudo launchctl kickstart -k system/org.safix.install
    else
        sudo systemctl restart safix.service
    fi
    verify
}
