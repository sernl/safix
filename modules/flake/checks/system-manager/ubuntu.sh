#!/usr/bin/env bash
# Only on a fresh GitHub-hosted Ubuntu runner: the switch owns /etc and systemd.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $SYSTEM == x86_64-linux ]]
trap 'echo "failed at line $LINENO" >&2' ERR
repo=$PWD
work=$(mktemp -d)
cp modules/flake/checks/system-manager/flake.nix "$work/"
cd "$work"
mkdir repo
git -C "$repo" archive HEAD | tar -x -C repo
# Keep both identities outside the flake and the only plaintext in pipes or the stores.
key=/run/safix-test-key
sudo test ! -e "$key"
sudo "$(command -v age-keygen)" -o "$key"
recipient=$(sudo "$(command -v age-keygen)" -y "$key")
rotate() {
  head -c 48 /dev/urandom | age -r "$recipient" >token.age
}
rotate
nix flake lock
sudo useradd --create-home safix-home
uid=$(id -u safix-home)
runtime=/run/user/$uid
sudo loginctl enable-linger safix-home
sudo systemctl start "user@$uid.service"
sudo install -m 0600 -o safix-home "$key" /run/safix-home-key
as_home() {
  sudo -Hu safix-home env XDG_RUNTIME_DIR="$runtime" DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" PATH="$PATH" "$@"
}
check_home() {
  sudo "$(command -v age)" -d -i "$key" token.age | as_home cmp -s - "$runtime/safix/token"
}
echo 'home-manager standalone: activate, start through the user manager and rotate'
activate_home() {
  local profile
  profile=$(nix build --no-link --print-out-paths .#homeConfigurations.reader.activationPackage)
  as_home "$profile/activate"
  check_home
}
activate_home
as_home systemctl --user restart safix.service
as_home systemctl --user is-active safix.service
check_home
rotate
activate_home

echo 'System Manager: install before userborn and before the reader'
manager=$(nix build --no-link --print-out-paths .#default)/bin/system-manager
switch() {
  "$manager" switch --sudo --flake ".#$1"
}
check_host() {
  systemctl is-active userborn.service
  systemctl is-active safix-install-secrets.service
  systemctl is-active safix-reader.service
  [[ $(stat -c '%U:%G:%a' /run/safix/token) == safix-reader:safix-reader:400 ]]
  sudo "$(command -v age)" -d -i "$key" token.age | sudo -u safix-reader cmp -s - /run/safix/token
  sudo cmp -s /run/safix/token /run/safix-for-users/early
  [[ $(findmnt -n -o FSTYPE -M /run/safix.d) == ramfs ]]
}
switch installed
check_host
invocation() { systemctl show -p InvocationID --value "$1.service"; }
first=$(invocation safix-install-secrets)
reader=$(invocation safix-reader)
echo 'System Manager: identical switch reinstalls without restarting the reader'
switch installed
check_host
[[ $(invocation safix-install-secrets) != "$first" ]]
[[ $(invocation safix-reader) == "$reader" ]]
echo 'System Manager: changed value restarts the reader'
rotate
switch installed
check_host
[[ $(invocation safix-reader) != "$reader" ]]
echo 'System Manager: boot transaction without existing stores'
sudo systemctl stop safix-reader.service safix-install-secrets.service safix-install-users-secrets.service
sudo rm /run/safix /run/safix-for-users
sudo umount /run/safix.d /run/safix.d-for-users
sudo systemctl start safix-reader.service
check_host
echo 'System Manager: removal'
switch removed
for path in /run/safix{,-for-users} /run/safix.d{,-for-users}; do
  [[ ! -e $path && ! -L $path ]]
done
for unit in safix-install-secrets safix-install-users-secrets safix-reader; do
  [[ $(systemctl show -p LoadState --value "$unit.service") == not-found ]]
done
