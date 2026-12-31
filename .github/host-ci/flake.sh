#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
source .github/host-ci/sign.sh
source_tree=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).outPath')
nixpkgs=$(nix eval --raw --impure --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.rev')
work=$(mktemp -d)
export PATH=/private/var/db/safix-tools/bin:/usr/local/bin:$PATH
unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE
if [[ $(uname) == Linux ]]; then
    guest=$(docker run --rm -id --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
        --mount "type=bind,src=$work,dst=/delivery,readonly" \
        --mount "type=bind,src=/usr/local/bin/sops,dst=/usr/local/bin/sops,readonly" \
        --mount "type=bind,src=/usr/local/bin/safix,dst=/usr/local/bin/safix,readonly" alpine:latest sh)
    trap 'docker stop -t 1 "$guest" >/dev/null' EXIT
    target() { docker exec -i "$guest" "$@"; }
    target apk add --no-cache age openrc diffutils openssh-keygen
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
  inputs.nixpkgs.url = "github:nixos/nixpkgs/$nixpkgs";
  inputs.safix = { url = "path:$source_tree"; flake = false; };
  outputs = { self, nixpkgs, safix }: {
    safix.lib = (import (safix + "/lib") { inherit (nixpkgs) lib; }).mkVault {
      root = ./.;
      modules = [ ./signing.nix { flake.safix = {
        users.alice = {
          recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")";
          private.token = {};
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
printf '{}\n' >signing.nix
git add flake.nix signing.nix
nix flake lock
git add flake.lock
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
openssl rand -hex 32 | tr -d '\n' | safix set alice token
safix bundle alice --user --machine web --output "$work/person"
grep -Eq '"mode"[[:space:]]*:[[:space:]]*"0600"' "$work/person/manifest.json"
safix fix --yes
git add -A
git commit -qm 'record recipients' --allow-empty
export SAFIX_SIGNING_KEY=$RUNNER_TEMP/flake-signer
ssh-keygen -t ed25519 -q -N '' -f "$SAFIX_SIGNING_KEY"
cat >signing.nix <<EOF
{
  flake.safix.signing.required = true;
  flake.safix.users.alice.signingKey = "$(cat "$SAFIX_SIGNING_KEY.pub")";
}
EOF
git commit -qam 'require signing'
printf 'yes\n' | safix sign --adopt
approve sign --machine web
roster=$(shasum -a 256 .safix/roster | cut -d ' ' -f1)
safix bundle web --output "$work/web"
target safix host trust --from "$directory/web" --trusted-roster "$roster"
target safix host update --from "$directory/web"
safix get alice token | target cmp -s - "$store/token"
{ printf 'TOKEN='; safix get alice token; } | target cmp -s - "$store/env"
target safix host remove --yes
