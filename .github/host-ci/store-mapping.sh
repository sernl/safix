#!/usr/bin/env bash
# Run the same operator commands with either declaration front end.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME=$work SAFIX_AGE_KEY_FILE=$work/operator.txt
unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
recipient=$(age-keygen -y "$SAFIX_AGE_KEY_FILE")
mkdir "$work/repo"
cd "$work/repo"
git init -q
git config user.name alice
git config user.email alice@example.invalid
case $1 in
    toml)
        if command -v nix; then exit 1; fi
        cat >safix.toml <<EOF
[project]
name = "stores"
revision = "1.0"
[users.alice]
recipient = "$recipient"
[profiles.default]
token = { held_by = "alice" }
[age-dotenv.files.team]
path = "team.env.age"
all_recipients_after_write = ["$recipient"]
[age-dotenv.mappings.api]
mode = "safix-to-age-dotenv"
safix = { user = "alice", name = "token" }
age-dotenv = { file = "team", key = "TOKEN" }
EOF
        ;;
    flake)
        cat >flake.nix <<EOF
{
  inputs.nixpkgs.url = "path:$2";
  inputs.safix = { url = "path:$3"; flake = false; };
  outputs = { self, safix, nixpkgs }: {
    safix.lib = (import (safix + "/lib") { inherit (nixpkgs) lib; }).mkVault {
      root = ./.;
      modules = [ { flake.safix = {
        users.alice = { recipient = "$recipient"; private.token = {}; };
        ageDotenv = {
          files.team = { path = "team.env.age"; allRecipientsAfterWrite = [ "$recipient" ]; };
          mappings.api = {
            mode = "safix-to-age-dotenv";
            safix = { user = "alice"; name = "token"; };
            ageDotenv = { file = "team"; key = "TOKEN"; };
          };
        };
      }; } ];
    };
  };
}
EOF
        git add flake.nix
        nix flake lock
        ;;
    *) exit 2 ;;
esac
printf 'OTHER=unchanged\n' | age -r "$recipient" -o team.env.age
git add -A
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
head -c 24 /dev/urandom | base64 | tr -d '\n' | safix set alice token
cp team.env.age "$work/before"
safix sync age-dotenv --dry-run --json | jq -e '.dry_run == true' >/dev/null
cmp "$work/before" team.env.age
safix sync age-dotenv
safix audit age-dotenv
{ printf 'OTHER=unchanged\nTOKEN='; safix get alice token; printf '\n'; } |
    cmp - <(age -d -i "$SAFIX_AGE_KEY_FILE" team.env.age)
cp team.env.age "$work/after"
safix sync age-dotenv
cmp "$work/after" team.env.age
printf 'line\rnext' | safix set alice token
if safix sync age-dotenv; then exit 1; fi
cmp "$work/after" team.env.age
echo "Store declaration: $1 preview, update, audit, unchanged and refused value passed"
