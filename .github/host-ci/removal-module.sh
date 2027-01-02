#!/usr/bin/env bash
# Test a rebuilt system against a replacement. The host key never enters the flake.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
umask 077
source_path=$(nix eval --impure --raw --expr '(builtins.getFlake (toString ./.)).outPath')
package=$(nix build -L --no-link --print-out-paths .#safix)
export PATH=$package/bin:$PATH
if [[ $(uname) == Darwin ]]; then
    device=$(hdiutil attach -nomount ram://65536)
    device=${device%% *}
    diskutil erasevolume HFS+ "safix-$$" "$device" >/dev/null
    trap 'hdiutil detach "$device"' EXIT
    keys=/Volumes/safix-$$
else
    keys=$(mktemp -d /dev/shm/removal.XXXXXXXX)
fi
mkdir "$keys/host"
for key in alice bob host/web; do age-keygen -pq=false -o "$keys/$key" 2>/dev/null; done
export SOPS_AGE_KEY_FILE=$keys/alice
cd "$(mktemp -d)"
git init -q
git config user.name alice
git config user.email alice@example.org
cat >people.nix <<EOF
{
  flake.safix = {
    users.alice = {
      recipient = "$(age-keygen -y "$keys/alice")";
      private.token = { };
      sharedWith.bob.token = { };
      sharedWith.web.token = { };
    };
    users.bob.recipient = "$(age-keygen -y "$keys/bob")";
    machines.web = { recipient = "$(age-keygen -y "$keys/host/web")"; owner = "bob"; };
  };
}
EOF
cat >flake.nix <<EOF
{
  inputs.safix.url = "path:$source_path";
  inputs.nixpkgs.follows = "safix/nixpkgs";
  inputs.nix-darwin.follows = "safix/nix-darwin";
  outputs = { self, safix, nixpkgs, nix-darwin }: {
    safix.lib = safix.lib.mkVault { root = self; modules = [ ./people.nix ]; };
    darwinConfigurations.web = nix-darwin.lib.darwinSystem {
      modules = [ safix.darwinModules.safix {
        nixpkgs.hostPlatform = "aarch64-darwin";
        system.stateVersion = 6;
        safix = {
          flake = self;
          machine = "web";
          identity.keyFile = "$keys/host/web";
          identity.deriveHostKeys = false;
          installer.symlinkPath = "/private/var/run/safix";
          installer.secretsMountPoint = "/private/var/run/safix.d";
        };
      } ];
    };
    checks.x86_64-linux.removal = (import nixpkgs { system = "x86_64-linux"; }).testers.runNixOSTest {
      name = "removal";
      nodes.web = {
        virtualisation.sharedDirectories.hostkey = { source = "$keys/host"; target = "/mnt/key"; };
        specialisation.updated.configuration = {
          imports = [ safix.nixosModules.safix ];
          safix = {
            flake = self;
            machine = "web";
            identity.keyFile = "/mnt/key/web";
            identity.deriveHostKeys = false;
          };
        };
      };
      testScript = ''
        web.start()
        web.wait_for_unit("multi-user.target")
        web.fail("test -e /run/safix/token")
        web.succeed("test -f /mnt/key/web")
        web.succeed("/run/current-system/specialisation/updated/bin/switch-to-configuration test")
        web.succeed("test \$(wc -c </run/safix/token) = 48")
      '';
    };
  };
}
EOF
git add people.nix flake.nix
nix flake lock
git add flake.lock
git commit -qm project
safix fix --yes
git add -A
git commit -qm policy
value() { head -c "$1" /dev/urandom | base64 | tr -d '\n' | safix set alice token; }
value 24
SOPS_AGE_KEY_FILE=$keys/bob sops decrypt "$(find secrets -name '*.yaml')" >/dev/null
before=$(git rev-parse HEAD)
if SAFIX_NIX=/missing/nix safix removeuser bob --successor alice --yes 2>"$keys/refusal"; then exit 1; fi
grep -F 'install Nix' "$keys/refusal"
[[ $before == "$(git rev-parse HEAD)" && -z $(git status --porcelain) ]]
safix removeuser bob --successor alice --yes
value 36
safix check
file=$(find secrets -name '*.yaml')
SOPS_AGE_KEY_FILE=$keys/host/web sops decrypt "$file" >/dev/null
if SOPS_AGE_KEY_FILE=$keys/bob sops decrypt "$file" >/dev/null 2>&1; then exit 1; fi
if [[ $(uname) == Darwin ]]; then
    installer=$(nix build -L --no-link --print-out-paths .#darwinConfigurations.web.config.system.build.safix-installer)
    sudo "$installer"
    sudo test -f /private/var/run/safix/token
    [[ $(sudo wc -c /private/var/run/safix/token | awk '{print $1}') == 48 ]]
else
    sudo setfacl -m "u:$(id -u):rw" /dev/kvm
    driver=$(nix build -L --no-link --print-out-paths .#checks.x86_64-linux.removal.driver)
    "$driver/bin/nixos-test-driver" -o "$RUNNER_TEMP"
fi
echo 'Only the retained machine key opened the replacement; rebuilt activation installed it.'
