#!/usr/bin/env bash
# Use only on disposable, hosted runners, after install.sh.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
repo=$PWD
host_path=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:$PATH
unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE SAFIX_VAULT_ROOT SAFIX_TRUSTED_ROSTER
current=/usr/local/bin/safix
if [[ $(uname) == Darwin ]]; then current=/private/var/db/safix-tools/bin/safix; fi
machine() { sudo "PATH=$host_path" "$current" host "$@"; }
nixlib=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.outPath + "/lib"')
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
source_tree=$work/current-resolver
mkdir "$source_tree" "$work/tmp"
git archive HEAD lib modules/flake/safix modules/consume | tar -x -C "$source_tree"
export TMPDIR=$work/tmp
ln -s "$TMPDIR" "$work/linked-tmp"
if [[ $(uname) == Darwin ]]; then
    account=$(id -un)
    machine setup --user-store "$account" --yes
    memory=/private/var/run/safix-user-$(id -u)
    export SAFIX_DARWIN_USER_STORE=1
    state=/var/db/safix store=/var/run/safix
    target=aarch64-apple-darwin
else
    memory=$(mktemp -d /dev/shm/upgrade.XXXXXX)
    state=/var/lib/safix store=/run/safix
    target=x86_64-unknown-linux-musl
fi
export HOME=$work/home SAFIX_STAGING_DIR=$memory XDG_RUNTIME_DIR=$memory
export XDG_CONFIG_HOME=$HOME/.config XDG_STATE_HOME=$HOME/.local/state GIT_CONFIG_GLOBAL=$HOME/.gitconfig
export SAFIX_AGE_SSH_KEY_PATHS=
mkdir -m 700 "$HOME"
keys=$(mktemp -d "$memory/keys.XXXXXX")
export SAFIX_AGE_KEY_FILE=$keys/identity
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
alice=$(age-keygen -y "$SAFIX_AGE_KEY_FILE")
age-keygen -y "$SAFIX_AGE_KEY_FILE" >"$keys/recipient"
ssh-keygen -t ed25519 -q -N '' -C fixture -f "$keys/signer"
git config --global user.name 'Upgrade test'
git config --global user.email test@example.invalid
git config --global init.defaultBranch main

commit_all() {
    git -C "$1" add -A
    git -C "$1" diff --cached --quiet || git -C "$1" commit -qm fixture
}

mint() { openssl rand -hex 32 | tr -d '\n' | "$1" set alice "$2"; }
value() { "$1" get --reason 'verify release compatibility' alice "$2"; }
digest() { value "$@" | shasum -a 256; }

# Compare both the tracked bytes and the selected commits: an unsolicited
# rewrite of even one timestamp or one vault pointer must be visible here.
clean() {
    [[ $(git rev-parse HEAD) == "$project_head" && -z $(git status --porcelain) ]]
    [[ $(git -C "$storage" rev-parse HEAD) == "$storage_head" && -z $(git -C "$storage" status --porcelain) ]]
}

refuses() {
    local code=$1 status=0
    shift
    "$@" >"$work/refusal" 2>"$work/diagnostic" || status=$?
    [[ $status == 1 ]] && grep -qF "$code" "$work/refusal" "$work/diagnostic" || {
        echo "expected exit 1 and $code, got exit $status" >&2
        exit 1
    }
}

# Unsigned raw age ciphertext has no way to identify its X25519 recipient.
# A signed audience record removes this one failing finding.
check_project() {
    local status=0
    "$1" check --json >"$work/report" || status=$?
    if [[ $2 == signed ]]; then
        [[ $status == 0 ]]
        jq -e '.schema == "check/1" and .ok and all(.findings[]; .fails == false)' "$work/report" >/dev/null
    else
        [[ $status == 1 ]]
        jq -e '.schema == "check/1" and .ok == false and
          ([.findings[] | select(.fails) | .code] == ["safix::check::recipient_roster_unverifiable"])' "$work/report" >/dev/null
    fi
}

migration() (
    local writer=$1 reader=$2 dir=$work/$version-$3
    mkdir "$dir"
    cd "$dir"
    mkdir migration
    printf '{ "token.age".publicKeys = [ "%s" ]; }\n' "$alice" >secrets.nix
    printf '[users.alice]\nkeys = ["%s"]\n' "$alice" >subjects.toml
    openssl rand -hex 32 | tr -d '\n' | age -R "$keys/recipient" -o token.age
    "$writer" migrate plan --from agenix --rules secrets.nix --subjects subjects.toml \
        --source-identity "$SAFIX_AGE_KEY_FILE" --out migration
    git init -q project
    cd project
    cp ../migration/declarations.toml safix.toml
    commit_all .
    "$writer" fix --yes
    commit_all .
    jq '.version = 99' ../migration/plan.json >../migration/future.json
    refuses safix::migration_refused "$reader" migrate ../migration/future.json
    [[ -z $(git status --porcelain) ]]
    "$reader" migrate ../migration/plan.json
    value "$reader" token | cmp -s - <(age -d -i "$SAFIX_AGE_KEY_FILE" ../token.age)
    check_project "$writer" unsigned
)

declarations() (
    mkdir "$work/$version-refusals"
    cd "$work/$version-refusals"
    git init -q
    printf '[project]\nname = "upgrade"\nrevision = "99.0"\n' >safix.toml
    commit_all .
    for binary in "$old" "$current"; do
        refuses safix::declaration_invalid "$binary" check --json
        jq -e '.schema == "refusal/1" and .code == "safix::declaration_invalid" and (.message | contains("revision"))' "$work/refusal" >/dev/null
    done
    if [[ $version == 0.8.0 ]]; then
        printf '[project]\nname = "upgrade"\nrevision = "1.0"\n[vault]\nroot = "vault"\n' >safix.toml
        refuses safix::declaration_field_refused "$old" check --json
        jq -e '.message | contains("vault")' "$work/refusal" >/dev/null
        printf '[project]\nname = "upgrade"\nrevision = "1.0"\n[signing]\nrequired = true\n' >safix.toml
        refuses safix::declaration_invalid "$old" check --json
        jq -e '.message | contains("signing")' "$work/refusal" >/dev/null
    fi
)

agreement() (
    local dir=$work/$version-agreement
    git init -q "$dir"
    cd "$dir"
    cat >safix.toml <<EOF
[project]
name = "upgrade"
revision = "1.0"
[users.alice]
recipient = "$alice"
[profiles.default]
TOKEN = {}
[age-dotenv.files.team]
path = "team.env.age"
all_recipients_after_write = ["$alice"]
[age-dotenv.mappings.token]
mode = "two-way"
safix = { user = "alice", name = "token" }
age-dotenv = { file = "team", key = "TOKEN" }
EOF
    echo /team.env.age >.gitignore
    printf '# baseline\n' | age -R "$keys/recipient" -o team.env.age
    commit_all .
    "$old" fix --yes
    commit_all .
    for binary in "$old" "$current" "$old"; do
        mint "$binary" token
        "$binary" sync age-dotenv
        "$binary" audit age-dotenv
        age -d -i "$SAFIX_AGE_KEY_FILE" team.env.age | grep -q '^# safix-sync-state TOKEN safix-sync-v2 '
        value "$binary" token >/dev/null
    done
    for binary in "$current" "$old"; do
        "$binary" log -n 3 --json | jq -se 'length == 3 and all(.[]; .schema == "access-log-record/1")' >/dev/null
    done
)

adopt() {
    export SAFIX_SIGNING_KEY=$keys/signer
    if [[ $1 == toml ]]; then
        printf '\n[signing]\nrequired = true\n' >>safix.toml
        awk 'NR==FNR {key=$0; next} {print} /^\[users.alice\]/ {print "signing_key = \"" key "\""}' "$keys/signer.pub" safix.toml >signed.toml
        mv signed.toml safix.toml
    else
        printf '{ flake.safix = { signing.required = true; users.alice.signingKey = "%s"; }; }\n' "$(cat "$keys/signer.pub")" >signing.nix
    fi
    commit_all .
    printf 'yes\n' | "$old" sign --adopt
    PATH="${old%/*}:$PATH" approve sign "$2" "$3"
}

project() (
    local kind=$1 layout=$2 trust=$3
    echo "upgrade $version $kind $layout $trust"
    dir=$work/$version-$kind-$layout-$trust
    mkdir -p "$dir"
    git init -q "$dir/project"
    cd "$dir/project"
    storage=$PWD
    if [[ $layout == vault ]]; then
        storage=$PWD/vault
        git init -q "$storage"
        echo .sops-vault-rules.yaml >vault/.gitignore
        commit_all "$storage"
        echo /vault/ >.gitignore
        export SAFIX_VAULT_ROOT=$storage
    fi
    if [[ $kind == toml ]]; then
        cat >safix.toml <<EOF
[project]
name = "upgrade"
revision = "1.0"
[users.alice]
recipient = "$alice"
[profiles.default]
TOKEN = {}
RAW = { format = "age" }
PASSWORD = { type = "password", generate = true }
DEPLOY = { type = "ssh_private_key", generate = { files = { PEER = { output = "public", secret = false } } } }
PEER = {}
EOF
        if [[ $layout == vault ]]; then
            printf '\n[vault]\nroot = "vault"\nnaming_key = "%064d"\n' 1 >>safix.toml
        fi
    else
        write_flake() {
            local resolver=$1
        cat >flake.nix <<EOF
{
  inputs.library = { url = "path:$nixlib"; flake = false; };
  inputs.safix = { url = "path:$resolver"; flake = false; };
  outputs = { self, library, safix }: {
    safix.lib = (import (safix + "/lib") { lib = import library; }).mkVault {
      root = ./.;
      modules = [ ./layout.nix ./signing.nix { flake.safix.users.alice = {
        recipient = "$alice";
        private = {
          token = {};
          raw.format = "age";
          password.generator.type = "password";
          deploy.generator = {
            type = "ssh_private_key";
            files.peer = { output = "public"; secret = false; };
          };
          peer = {};
        };
      }; } ];
    };
  };
}
EOF
        }
        write_flake "$released_tree"
        echo '{}' >signing.nix
        echo '{}' >layout.nix
        if [[ $layout == vault ]]; then
            printf '{ flake.safix.vault = { root = ./.; namingKey = "%064d"; }; }\n' 1 >layout.nix
        fi
        git add flake.nix layout.nix signing.nix
        nix flake lock
    fi
    commit_all .
    "$old" fix --yes
    commit_all "$storage"
    commit_all .
    mint "$old" token
    mint "$old" raw
    if [[ $version == 0.8.0 && $(uname) == Darwin ]]; then
        # 0.8 does not recognise the admin-provisioned tmpfs. Pin it explicitly.
        "$old" generate --yes --allow-disk-staging
    else
        "$old" generate --yes
    fi
    "$old" fix --yes
    commit_all "$storage"
    commit_all .
    if [[ $trust == signed ]]; then
        adopt "$kind" --user alice
    fi
    check_project "$old" "$trust"
    git -C "$storage" grep -q '^safix-definition-v2 ' HEAD -- state/
    git -C "$storage" grep -q '^safix-age-audience-v1 ' HEAD -- state/
    git -C "$storage" grep -q '^v1 created=' HEAD -- state/
    if [[ $kind == flake ]]; then
        project_head=$(git rev-parse HEAD)
        storage_head=$(git -C "$storage" rev-parse HEAD)
        check_project "$current" "$trust"
        clean
        write_flake "$source_tree"
        nix flake lock
        commit_all .
    fi
    project_head=$(git rev-parse HEAD)
    storage_head=$(git -C "$storage" rev-parse HEAD)
    check_project "$current" "$trust"
    TMPDIR=$work/linked-tmp "$current" fix --yes
    for name in token raw password deploy peer; do
        before=$(digest "$old" "$name")
        after=$(digest "$current" "$name")
        [[ $before == "$after" ]]
    done
    clean
    raw=$(digest "$current" raw)
    deploy=$(digest "$current" deploy)
    peer=$(digest "$current" peer)
    git -C "$storage" switch -qc incoming
    mint "$old" token
    incoming=$(digest "$old" token)
    git -C "$storage" switch -q main
    mint "$current" token
    if git -C "$storage" merge --no-edit incoming; then exit 1; fi
    [[ -n $(git -C "$storage" ls-files -u) ]]
    "$current" merge --theirs-all
    git -C "$storage" commit -qm merged
    [[ $(digest "$current" token) == "$incoming" ]]
    password=$(digest "$current" password)
    "$current" rotate --yes alice password
    changed=$(digest "$current" password)
    [[ $password != "$changed" ]]
    check_project "$current" "$trust"
    check_project "$old" "$trust"
    [[ $(digest "$old" token) == "$incoming" && $(digest "$old" password) == "$changed" ]]
    "$current" bundle alice --user --output "$dir/person"
    [[ $(digest "$old" raw) == "$raw" && $(digest "$old" deploy) == "$deploy" && $(digest "$old" peer) == "$peer" ]]
    (
        cd "$dir/person"
        jq --arg key "$SAFIX_AGE_KEY_FILE" '.ageKeyFile = $key' manifest.json >local.json
        "$current" install local.json
    )
    for name in token raw password deploy; do
        value "$current" "$name" | cmp -s - "$memory/safix/$name"
    done
    if [[ $version == 0.8.0 && $kind == flake && $layout == plain ]]; then
        printf '{ flake.safix = { signing.required = true; users.alice.signingKey = "%s"; }; }\n' "$(cat "$keys/signer.pub")" >signing.nix
        commit_all .
        refuses safix::nix_schema_mismatch "$old" check --json
        jq -e '.message | contains("statement")' "$work/refusal" >/dev/null
    fi
)

upgrade_host() (
    echo "upgrade $version host"
    dir=$work/$version-host
    mkdir "$dir"
    git init -q "$dir/project"
    cd "$dir/project"
    sudo install -m 755 "$old" "$current"
    machine setup web --generate-key --yes >/dev/null 2>&1
    cat >safix.toml <<EOF
[project]
name = "upgrade"
revision = "1.0"
[users.alice]
recipient = "$alice"
[machines.web]
recipient = "$(sudo "$(command -v age-keygen)" -y "$state/identity.txt")"
[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"] }
EOF
    commit_all .
    "$old" fix --yes
    commit_all .
    mint "$old" token
    "$old" bundle web --output "$dir/first"
    "$repo/standalone/bin/safix" bundle web --output "$dir/current-wire"
    machine update --from "$dir/current-wire"
    value "$old" token | sudo cmp -s - "$store/token"
    machine update --from "$dir/first"
    value "$old" token | sudo cmp -s - "$store/token"
    first=$(digest "$old" token)
    sudo install -m 755 "$repo/standalone/bin/safix" "$current"
    machine boot
    value "$current" token | sudo cmp -s - "$store/token"
    mint "$current" token
    "$current" bundle web --output "$dir/second"
    machine update --from "$dir/second"
    value "$current" token | sudo cmp -s - "$store/token"
    machine rollback
    [[ $(sudo cat "$store/token" | shasum -a 256) == "$first" ]]
    since=$(machine status --json | jq -er '.installation.evidence[] | .since')
    sudo install -m 755 "$old" "$current"
    machine boot
    machine update --from "$dir/second"
    value "$old" token | sudo cmp -s - "$store/token"
    cp -R "$dir/second" "$dir/future"
    jq '.version = 99' "$dir/second/bundle.json" >"$dir/future/bundle.json"
    if machine update --from "$dir/future" >"$dir/refusal" 2>&1; then exit 1; fi
    # Releases before 0.10 refused an unknown version under a general code.
    case $version in
        0.9.*)
            grep -q 'safix::document_operation' "$dir/refusal"
            grep -q 'bundle version 99' "$dir/refusal"
            ;;
        *) grep -q 'safix::bundle_version_unknown' "$dir/refusal" ;;
    esac
    value "$old" token | sudo cmp -s - "$store/token"
    sudo install -m 755 "$repo/standalone/bin/safix" "$current"
    machine status --json | jq -e --arg old "$since" '.installation == null or all(.installation.evidence[]; .since != $old)'
    jq '.version = 99 | .future = true' "$dir/second/bundle.json" >"$dir/future/bundle.json"
    if machine update --from "$dir/future" >"$dir/refusal" 2>&1; then exit 1; fi
    grep -q 'safix::bundle_version_unknown' "$dir/refusal"
    grep -q 'upgrade safix' "$dir/refusal"
    value "$old" token | sudo cmp -s - "$store/token"

    sudo install -m 755 "$old" "$current"
    adopt toml --machine web
    "$old" bundle web --output "$dir/signed"
    roster=$(shasum -a 256 .safix/roster | cut -d ' ' -f1)
    machine trust --from "$dir/signed" --trusted-roster "$roster"
    machine update --from "$dir/signed"
    signed=$(digest "$old" token)
    sudo install -m 755 "$repo/standalone/bin/safix" "$current"
    machine boot
    value "$current" token | sudo cmp -s - "$store/token"
    mint "$current" token
    "$current" bundle web --output "$dir/next"
    machine update --from "$dir/next"
    value "$current" token | sudo cmp -s - "$store/token"
    machine rollback
    [[ $(sudo cat "$store/token" | shasum -a 256) == "$signed" ]]
    sudo install -m 755 "$old" "$current"
    machine boot
    if machine update --from "$dir/signed" >"$dir/refusal" 2>&1; then exit 1; fi
    grep -q 'safix::signing_refused' "$dir/refusal"
    [[ $(sudo cat "$store/token" | shasum -a 256) == "$signed" ]]
    sudo install -m 755 "$repo/standalone/bin/safix" "$current"
    machine remove --yes
)

release() {
    version=$1
    digest_linux=$2 digest_mac=$3
    stem=safix-$version-$target
    checksum=$digest_linux
    if [[ $(uname) == Darwin ]]; then checksum=$digest_mac; fi
    curl -fsSL --proto '=https' --tlsv1.2 -o "$work/$stem.tar.gz" \
        "https://github.com/sernl/safix/releases/download/v$version/$stem.tar.gz"
    printf '%s  %s\n' "$checksum" "$work/$stem.tar.gz" | shasum -a 256 -c -
    tar -xzf "$work/$stem.tar.gz" -C "$work" "$stem/safix"
    old=$work/$stem/safix
    "$old" --version | grep -F "$version"
    released_tree=$work/$version-resolver
    git init -q --bare "$work/$version.git"
    git -C "$work/$version.git" fetch -q --depth=1 https://github.com/sernl/safix.git "$4"
    mkdir "$released_tree"
    git -C "$work/$version.git" archive "$4" lib modules/flake/safix modules/consume | tar -x -C "$released_tree"
    declarations
    agreement
    migration "$old" "$current" forward
    migration "$current" "$old" reverse
    if [[ $version != 0.8.0 ]]; then upgrade_host; fi
    for kind in toml flake; do
        for layout in plain vault; do
            if [[ $version == 0.8.0 && $kind == toml && $layout == vault ]]; then continue; fi
            project "$kind" "$layout" unsigned
            if [[ $version != 0.8.0 ]]; then project "$kind" "$layout" signed; fi
        done
    done
}

# Version, Linux x86_64 and macOS arm64 archive SHA-256, and tagged resolver commit.
release 0.8.0 d3333496ca4e9648ca7fb1512276ea3aee33e64bb40ebc7d4548d3f4b7ae9b26 f115d4431e3a4b6252f5dbdb9041bac27f32ea48458f8f2df0b090af0a3cacad 322e31533873dce81e432446041bf84a0d72cbbe
release 0.9.0 72d6e475b8d69551569f4fdeb7c01d4f656893303a9edeaecfc347dd42856aa5 fd81ead7ad6a73c236ff662e9a64c85560844bb7b1fa90ee93e7116c9d4af6c3 99fae12f87fcd4724e5283a781b8c5dcb4918242
release 0.9.1 68c68c6f4a4bb22dd8b7fa816f1d735b29836d20858477d2b184815caddb690e 9e300fd53c1f9671e92f87afb241db7afc0d38b8f0470c13ba19b5f72db7951d f71dffbf1b9b1b935ccdcee57ca932e61b39efd6
release 0.10.0 aa8a7e018b7a6e8db044f5d58945d6cd834423467e5cdc487d0c72911f3b0bd6 7fc082d3f1b493539c01ab7735507d5442852b817c3432f66eee65ada131eca8 5c95ceca1151ced3af0f9e183cb96951fe45e836
release 0.10.1 503079b1ff868ada836f9da2886911f5235e8121b009733f39c2955b56ed1e58 dc018d57883cabbcd7b2f1bad1ed1bb621b915bd147164adba75e20175f98161 06d734780a2f2cbd6c05715dc26d52ea45b46c61
rm -rf "$keys" "$work"
if [[ $(uname) == Darwin ]]; then
    machine remove --user-store "$account" --yes
else
    rm -rf "$memory"
fi
