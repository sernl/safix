#!/usr/bin/env bash
# Linux x86-64: GDB stops the writer after each successful rename, not its children.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $(uname -m) == x86_64 ]]
export PATH="$PWD/target/debug:$PATH"
modules="$PWD/modules/flake/safix"
lib=$(nix eval --impure --raw --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.outPath')/lib
work=$(mktemp -d /dev/shm/add-crash.XXXXXXXX)
shim=$(mktemp)
trap 'rm -rf -- "$work" "$shim"' EXIT
export HOME="$work" TMPDIR="$work" SAFIX_AGE_KEY_FILE="$work/identity" SOPS_AGE_KEY_FILE="$work/identity"
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
alice=$(age-keygen -y "$SAFIX_AGE_KEY_FILE")
bob=$(age-keygen 2>/dev/null | age-keygen -y)
ssh-keygen -q -t ed25519 -N '' -C alice -f "$work/signer"
cat > "$shim" <<'GIT'
#!/usr/bin/env bash
set -eu
git "$@"
if [[ $1 == -C && $2 == "$KILL_ROOT" && " $* " == *" core.fsync=all "* && " $* " == *" $AFTER "* ]]; then
    [[ /proc/$PPID/exe -ef $(command -v safix) ]]
    kill -KILL "$PPID"
fi
GIT
chmod 700 "$shim"
cat > "$work/checkpoint" <<'GDB'
set pagination off
set confirm off
set debuginfod enabled off
set print thread-events off
set $writes = 0
catch syscall rename renameat renameat2
commands
  silent
  if $rax == 0
    python
import os
if os.path.exists(os.environ['MARKER']):
    gdb.execute('set $writes = $writes + 1')
    if int(gdb.parse_and_eval('$writes')) == int(os.environ['AFTER']):
        gdb.execute('kill')
        print('killed-inferior', flush=True)
        gdb.execute('quit')
    end
  end
  continue
end
run
GDB
# Only answer the signed declaration review. Never log the terminal buffer.
cat > "$work/review" <<'PY'
import os, pty, sys
pending = b''
def approve(fd):
    global pending
    data = os.read(fd, 4096)
    pending += data
    if b'[y/N] ' in pending:
        os.write(fd, b'yes\n')
        pending = b''
    return data
sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:], approve)))
PY
setup() {
    cd "$work"
    git init -q "$format"
    cd "$format"
    git config user.name alice
    git config user.email alice@example.invalid
    unset SAFIX_ENTRY SAFIX_SIGNING_KEY
    if [[ $format == nix ]]; then
        export SAFIX_ENTRY="$PWD/entry.nix"
        cat > entry.nix <<EOF
let lib = import $lib; in (lib.evalModules {
  modules = [ $modules { _module.args.self = ./.; } ./people.nix ];
}).config.flake
EOF
        cat > people.nix <<EOF
{
  flake.safix.users.alice.recipient = "$alice";
  flake.safix.users.bob.recipient = "$bob";
  flake.safix.rotation.weekly.every = "7d";
}
EOF
    else
        cat > safix.toml <<EOF
[project]
name = "demo"
revision = "1.0"
[users.bob]
recipient = "$bob"
[rotation.weekly]
every = "7d"
[profiles.default]
[users.alice]
recipient = "$alice"
EOF
        if [[ $format == signed ]]; then
            export SAFIX_SIGNING_KEY="$work/signer"
            cat >> safix.toml <<EOF
signing_key = "$(cat "$work/signer.pub")"
[signing]
required = true
EOF
        elif [[ $format == vault ]]; then
            git init -q ../origin
            echo '.sops-vault-rules.yaml' > ../origin/.gitignore
            git -C ../origin add .gitignore
            git -C ../origin -c user.name=alice -c user.email=alice@example.invalid commit -qm origin
            git -c protocol.file.allow=always submodule add -q ../origin vault
            cat >> safix.toml <<EOF
[vault]
root = "vault"
naming_key = "$(printf '%064d' 1)"
EOF
        fi
    fi
    git add .
    git commit -qm declarations
    if [[ $format == signed ]]; then printf 'yes\n' | safix sign --adopt; fi
    safix fix --yes
    git add .
    git commit -q --allow-empty -m policy
    if [[ $format == signed ]]; then
        python3 "$work/review" safix add alice previous --type hex
    else
        safix add alice previous --type hex
    fi
    head=$(git rev-parse HEAD)
    tree=$(git write-tree)
}
# Bring in a newer signed value without touching the paths under publication.
pull_newer() {
    local peer="$work/peer"
    cp -a "$work/signed" "$peer"
    (cd "$peer" && safix rotate --yes alice previous)
    git pull --quiet --ff-only "$peer" HEAD
    test "$(git rev-parse HEAD^)" = "$head"
    head=$(git rev-parse HEAD)
    tree=$(git write-tree)
}
reject_rollback() {
    git revert --no-edit HEAD
    if safix get alice previous > /dev/null 2> "$work/reason"; then exit 1; fi
    grep -q 'newer version' "$work/reason"
}
check_marker() {
    local copy="$work/saved"
    cp -p "$MARKER" "$copy"
    chmod 644 "$MARKER"
    if safix get alice previous > /dev/null 2> "$work/reason"; then exit 1; fi
    grep -q 'recovery record' "$work/reason"
    chmod 600 "$MARKER"
    jq '.edit.vault_head = "damaged"' "$copy" > "$MARKER"
    if safix get alice previous > /dev/null 2> "$work/reason"; then exit 1; fi
    grep -q 'recovery record' "$work/reason"
    cp -p "$copy" "$MARKER"
    cp -a . "$work/foreign"
    if (cd "$work/foreign" && safix get alice previous > /dev/null 2> "$work/reason"); then exit 1; fi
    grep -q 'recovery record' "$work/reason"
}
exercise() {
    local step=$1 repo="$work/$format-$1" result=0
    local head=$head tree=$tree
    cp -a "$work/$format" "$repo"
    cd "$repo"
    if [[ $format == nix ]]; then export SAFIX_ENTRY="$PWD/entry.nix"; fi
    export MARKER="$PWD/.git/safix-rotation.json"
    if [[ $format == vault ]]; then export MARKER="$PWD/.git/modules/vault/safix-rotation.json"; fi
    local args=(safix add alice token --type hex --rotation weekly --share-with bob)
    local review=()
    if [[ $format == signed ]]; then review=(python3 "$work/review"); fi
    echo "interrupt $format $step"
    if [[ $step =~ ^[0-9]+$ ]]; then
        AFTER=$step timeout 60 "${review[@]}" gdb -q -nx --batch -x "$work/checkpoint" --args "${args[@]}" > "$work/report" 2>&1 || result=$?
        grep -q 'killed-inferior' "$work/report" || { grep -E 'Error|error|exited|Traceback' "$work/report" || true; exit 2; }
    else
        local root=$PWD
        if [[ $step == vault-* ]]; then root=$PWD/vault; fi
        SAFIX_GIT="$shim" KILL_ROOT="$root" AFTER="${step#vault-}" timeout 60 "${review[@]}" "${args[@]}" || result=$?
        [[ $result == 137 || $result == 247 ]]
    fi
    test -f "$MARKER"
    if [[ $step == 1 ]]; then
        writes=$(jq '1 + (.changes | length) + (.edit.declarations | length)' "$MARKER")
        test "$writes" -gt 3
    fi
    local state
    state=$(git status --porcelain -uall)
    for verb in check 'list alice' 'rotate --yes alice previous'; do
        # shellcheck disable=SC2086
        if safix $verb > /dev/null 2> "$work/reason"; then exit 1; fi
        grep -q 'safix add' "$work/reason"
    done
    test "$(safix get alice previous 2> "$work/reason" | wc -c)" -eq 64
    grep -q 'safix add' "$work/reason"
    test -f "$MARKER"
    test "$state" = "$(git status --porcelain -uall)"
    if [[ $format == signed && $step == 1 ]]; then
        check_marker
        pull_newer
    fi
    if [[ $step == *commit || ($format == vault && $step == add) ]]; then
        unset SAFIX_SIGNING_KEY
        "${args[@]}" 2> "$work/reason"
        grep -q 'already added, completed just now' "$work/reason"
        test "$(git rev-parse HEAD^)" = "$head"
        test "$(safix get alice token | wc -c)" -eq 64
    else
        if safix add alice previous --type hex 2> "$work/reason"; then exit 1; fi
        grep -q 'Took back the interrupted addition' "$work/reason"
        test "$(git rev-parse HEAD)" = "$head"
        test "$(git write-tree)" = "$tree"
    fi
    test ! -f "$MARKER"
    test -z "$(git status --porcelain -uall)"
    if [[ $format == vault ]]; then
        test -z "$(git -C vault status --porcelain -uall)"
        test "$(git rev-parse HEAD:vault)" = "$(git -C vault rev-parse HEAD)"
    fi
    safix check > /dev/null
    if [[ $format == signed && $step == 1 ]]; then
        reject_rollback
    fi
    cd "$work"
    rm -rf -- "$repo"
}
signed_removal() {
    local repo="$work/signed-removal" result=0
    cp -a "$work/signed" "$repo"
    cd "$repo"
    echo 'interrupt signed removal after staging'
    SAFIX_SIGNING_KEY="$work/signer" SAFIX_GIT="$shim" KILL_ROOT="$repo" AFTER=add \
        timeout 60 python3 "$work/review" safix removeuser bob --yes || result=$?
    [[ $result == 137 || $result == 247 ]]
    test "$(safix get alice previous 2> "$work/reason" | wc -c)" -eq 64
    grep -q 'safix removeuser' "$work/reason"
    safix removeuser bob --dry-run > /dev/null
    test "$(git rev-parse HEAD)" = "$head"
    test -z "$(git status --porcelain -uall)"
    safix check > /dev/null
}
signed_rotation() {
    local repo="$work/signed-rotation" result=0 before
    cp -a "$work/signed" "$repo"
    cd "$repo"
    cat >> safix.toml <<'EOF'
[profiles.default.OTHER]
held_by = "alice"
[profiles.default.TOKEN]
held_by = "alice"
EOF
    git commit -qam 'Declare service credential'
    timeout 60 python3 "$work/review" safix sign --declarations
    head -c 24 /dev/urandom | base64 | tr -d '\n' | safix set alice token
    cat >> safix.toml <<'EOF'
type = "hex"
generate.service = { verify = "exit 1", change = "exit 1" }
EOF
    git commit -qam 'Declare service'
    timeout 60 python3 "$work/review" safix sign --declarations
    before=$(git rev-parse HEAD)
    echo 'interrupt signed service rotation after staging'
    SAFIX_GIT="$shim" KILL_ROOT="$repo" AFTER=add safix rotate --yes alice token || result=$?
    test "$result" = 137
    test -f .git/safix-rotation.json
    test "$(safix get alice token | wc -c)" -eq 32
    test "$(safix get alice previous | wc -c)" -eq 64
    if safix rotate --yes alice other 2> "$work/reason"; then exit 1; fi
    grep -q 'no_generator' "$work/reason"
    test ! -f .git/safix-rotation.json
    test "$(git rev-parse HEAD)" = "$before"
    test -z "$(git status --porcelain -uall)"
    test "$(safix get alice token | wc -c)" -eq 32
}
tracked_marker() {
    cd "$work/signed"
    git pull --quiet --ff-only "$work/peer" HEAD
    cp -p "$work/saved" safix-rotation.json
    git add safix-rotation.json
    git commit -qm 'Track a file named like the local journal'
    test "$(safix get alice previous 2> "$work/reason" | wc -c)" -eq 64
    if grep -q 'Interrupted addition' "$work/reason"; then exit 1; fi
    git revert --no-edit HEAD
    git revert --no-edit HEAD~2
    if safix get alice previous > /dev/null 2> "$work/reason"; then exit 1; fi
    grep -q 'newer version' "$work/reason"
}
for format in toml nix signed vault; do
    setup
    if [[ $format == signed ]]; then
        signed_removal
        signed_rotation
    fi
    exercise 1
    for ((i = 2; i <= writes; i++)); do exercise "$i"; done
    if [[ $format == vault ]]; then exercise vault-add; exercise vault-commit; fi
    exercise add
    exercise commit
    if [[ $format == signed ]]; then tracked_marker; fi
done
