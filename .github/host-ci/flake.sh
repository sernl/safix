#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source_tree=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).outPath')
nixpkgs=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.outPath')
work=$(mktemp -d)
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:$PATH
unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE
if [[ $(uname) == Linux ]]; then
    guest=$(docker run --rm -id --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
        --mount "type=bind,src=$work,dst=/delivery,readonly" \
        --mount "type=bind,src=/usr/local/bin/safix,dst=/usr/local/bin/safix,readonly" alpine:latest sh)
    trap 'docker stop -t 1 "$guest" >/dev/null' EXIT
    target() { docker exec -i "$guest" "$@"; }
    target apk add --no-cache age openrc diffutils
    store=/run/safix
    state=/var/lib/safix
    directory=/delivery
else
    target() { sudo env PATH=/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin "$@"; }
    store=/var/run/safix
    state=/var/db/safix
    directory=$work
fi
if target sh -c 'command -v nix'; then exit 1; fi
target safix host setup web --generate-key --yes
recipient=$(target age-keygen -y "$state/identity.txt")
export SAFIX_AGE_KEY_FILE=$RUNNER_TEMP/operator.txt
age-keygen -o "$SAFIX_AGE_KEY_FILE"
mkdir "$RUNNER_TEMP/operator"
cd "$RUNNER_TEMP/operator"
git init -q
git config user.name Operator
git config user.email test@example.invalid
cat >flake.nix <<EOF
{
  inputs.nixpkgs.url = "path:$nixpkgs";
  inputs.safix = { url = "path:$source_tree"; flake = false; };
  outputs = { self, nixpkgs, safix }: {
    safix.lib = (import (safix + "/lib") { inherit (nixpkgs) lib; }).mkVault {
      root = ./.;
      modules = [{ flake.safix = {
        users.alice = {
          recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")";
          private.token.format = "age";
          sharedWith.web.token = {};
          perTag.edge.force.token.mode = "0600";
        };
        machines.web = {
          recipient = "$recipient";
          tags = [ "edge" ];
          templates.env.content = "TOKEN=<safix:token>";
        };
      }; }];
    };
  };
}
EOF
git add flake.nix
nix flake lock
git add flake.lock
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
openssl rand -hex 32 | tr -d '\n' | safix set alice token
safix bundle web --output "$work/web"
safix bundle alice --user --machine web --output "$work/person"
grep -Eq '"mode"[[:space:]]*:[[:space:]]*"0600"' "$work/person/manifest.json"
target safix host update --from "$directory/web"
safix get alice token | target cmp -s - "$store/token"
{ printf 'TOKEN='; safix get alice token; } | target cmp -s - "$store/env"
target safix host remove --yes
