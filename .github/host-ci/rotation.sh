#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
[[ $(uname) == Darwin ]]
nix=$(command -v nix)
export PATH=/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin
export SOURCE=$PWD
work=$(mktemp -d)
export REPO=$work/repo SAFIX_AGE_KEY_FILE=$work/identity
age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
mkdir "$REPO"
cd "$REPO"
git init -q
git config user.name fixture
git config user.email fixture@example.invalid
cat >safix.toml <<EOF
[project]
name = "rotation"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[rotation.daily]
every = "1d"
warn = "1d"
[profiles.default]
DEPLOY_KEY = { held_by = "alice", type = "ssh_private_key", generate = true, rotation = "daily" }
EXTERNAL = { held_by = "alice", rotation = "daily" }
EOF
git add safix.toml
git commit -qm declare
safix fix --yes
git add -A
git commit --allow-empty -qm policy
if safix host setup alice --user --rotate "$REPO" --allow-disk-store --yes; then exit 1; fi
[[ ! -f $HOME/Library/LaunchAgents/org.safix.rotate.plist ]]
safix host setup alice --user --rotate "$REPO" --allow-disk-store --allow-disk-staging --yes
safix host status --user 2>&1 | grep -F -- --allow-disk-staging
plutil -p "$HOME/Library/LaunchAgents/org.safix.rotate.plist" | grep -F -- --allow-disk-staging
safix host remove --user --yes
account=$(id -un)
sudo "$(command -v safix)" host setup --user-store "$account" --yes
safix generate --yes alice deploy_key
git rm -- ':(glob)**/deploy_key.stamps'
git commit -qm 'Make the key due'
old=$(git rev-parse HEAD)
cat >"$work/notify" <<'SH'
#!/bin/sh
cat >"$1"
exit 1
SH
chmod 700 "$work/notify"
export NOTIFY_DIR=$work
expr=$(cat <<'NIX'
let
  flake = builtins.getFlake (builtins.getEnv "SOURCE");
  pkgs = flake.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  home = flake.inputs.home-manager.lib.homeManagerConfiguration {
    inherit pkgs;
    modules = [ flake.homeModules.default {
      home.username = builtins.getEnv "USER";
      home.homeDirectory = builtins.getEnv "HOME";
      home.stateVersion = "24.05";
      safix.installer.package = flake.packages.${builtins.currentSystem}.safix-standalone;
      safix.rotation = {
        enable = true;
        repository = builtins.getEnv "REPO";
        notify = [ "${builtins.getEnv "NOTIFY_DIR"}/notify" "${builtins.getEnv "NOTIFY_DIR"}/outcome" ];
        environment = {
          PATH = "/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin";
          SAFIX_AGE_KEY_FILE = builtins.getEnv "SAFIX_AGE_KEY_FILE";
        };
        onCalendar = builtins.getEnv "SCHEDULE";
      };
    } ];
  };
in home.activationPackage
NIX
)
if SCHEDULE='*:00:13' "$nix" eval --impure --raw --expr "($expr).drvPath" >/dev/null 2>"$work/rejected"; then exit 1; fi
grep -F 'launchd cannot represent' "$work/rejected"
generation=$(SCHEDULE='Mon *-*-* 03:12:00' "$nix" build --impure --no-link --print-out-paths --expr "$expr")
plist=$work/rotate.plist
cp "$generation"/LaunchAgents/*safix-rotate.plist "$plist"
[[ $(plutil -extract StartCalendarInterval.Weekday raw "$plist") == 1 ]]
[[ $(plutil -extract StartCalendarInterval.Hour raw "$plist") == 3 ]]
[[ $(plutil -extract StartCalendarInterval.Minute raw "$plist") == 12 ]]
domain=gui/$(id -u)
job=$domain/$(plutil -extract Label raw "$plist")
launchctl bootstrap "$domain" "$plist"
launchctl kickstart "$job"
for _ in {1..45}; do
    if launchctl print "$job" | grep -F 'last exit code = 0'; then break; fi
    sleep 1
done
launchctl print "$job" | grep -F 'last exit code = 0'
[[ $(git rev-parse HEAD) != "$old" ]]
git ls-files --error-unmatch ':(glob)**/deploy_key.stamps'
[[ $(plutil -extract state raw "$work/outcome") == manual ]]
[[ $(plutil -extract entries.0.name raw "$work/outcome") == external ]]
safix rotate --due --dry-run --json >"$work/preview"
[[ $(plutil -extract upcoming.0.name raw "$work/preview") == deploy_key ]]
launchctl bootout "$job"
sudo "$(command -v safix)" host remove --user-store "$account" --yes
