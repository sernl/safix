#!/usr/bin/env bash
# Only on a fresh GitHub-hosted Ubuntu runner: the switch owns /etc and systemd.
set -euo pipefail
if [[ ${SAFIX_DISPOSABLE_RUNNER:-} != 1 || ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted || ${RUNNER_OS:-} != Linux ]]; then
  echo 'This switch requires an explicitly disposable GitHub-hosted Linux runner.' >&2
  exit 1
fi
case ${1:-} in
  home-manager|system-manager) profile=$1 ;;
  *) echo 'Expected home-manager or system-manager.' >&2; exit 1 ;;
esac
set -E
diagnose() {
  echo "failed at line $1" >&2
  sudo journalctl -b --no-pager _SYSTEMD_USER_UNIT=safix.service
  sudo journalctl -b --no-pager -u 'safix-install-*' -u 'safix-remove-*'
}
trap 'diagnose "$LINENO"' ERR
repo=$PWD
sudo swapoff --all
if [[ -n $(swapon --show --noheadings) ]]; then
  echo 'This test requires a runner without active swap.' >&2
  exit 1
fi
work=$(mktemp -d)
cp modules/flake/checks/system-manager/flake.nix "$work/"
cd "$work"
mkdir repo
git -C "$repo" archive HEAD | tar -x -C repo
case $(uname -m) in
  x86_64|aarch64) printf '%s-linux' "$(uname -m)" >system ;;
  *) exit 1 ;;
esac
# The machine and user run on separate identities outside the flake.
if [[ $profile == home-manager ]]; then
  key=/run/safix-home-key
else
  key=/run/safix-test-key
fi
sudo test ! -e "$key"
sudo "$(command -v age-keygen)" -o "$key"
recipient=$(sudo "$(command -v age-keygen)" -y "$key")
rotate() {
  head -c 48 /dev/urandom | base64 | age -r "$recipient" >token.age
}
rotate
nix flake lock
if [[ $profile == home-manager ]]; then
  sudo useradd --create-home safix-home
  uid=$(id -u safix-home)
  runtime=/run/user/$uid
  sudo loginctl enable-linger safix-home
  sudo systemctl start "user@$uid.service"
  sudo chown safix-home "$key"
  [[ $(stat -c '%u:%a' "$runtime") == "$uid:700" ]]
  as_home() {
    sudo -Hu safix-home env XDG_RUNTIME_DIR="$runtime" DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" PATH="$PATH" "$@"
  }
  as_home test -w "$runtime"
  # Hosted images export the runner's runtime path even to a fresh user
  # manager. Import only this login's runtime directory and private bus.
  as_home systemctl --user import-environment XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
  check_home() {
    sudo "$(command -v age)" -d -i "$key" token.age | as_home cmp -s - "$runtime/safix/token"
  }
  echo 'home-manager standalone: activate, start through the user manager and rotate'
  activate_home() {
    local generation
    generation=$(nix build --no-link --print-out-paths .#homeConfigurations.reader.activationPackage)
    as_home "$generation/activate"
    check_home
  }
  activate_home
  as_home systemctl --user restart safix.service
  as_home systemctl --user is-active safix.service
  check_home
  rotate
  activate_home
  exit 0
fi

echo 'System Manager: install before userborn and before the reader'
manager=$(nix build --no-link --print-out-paths .#default)/bin/system-manager
switch() {
  "$manager" switch --sudo --flake ".#$1"
}
check_host() {
  systemctl is-active userborn.service
  systemctl is-active safix-install-users-secrets.service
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
first_early=$(invocation safix-install-users-secrets)
reader=$(invocation safix-reader)
echo 'System Manager: identical switch reinstalls without restarting the reader'
switch installed
check_host
[[ $(invocation safix-install-secrets) != "$first" ]]
[[ $(invocation safix-install-users-secrets) != "$first_early" ]]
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

if [[ $(uname -m) == x86_64 ]]; then
  echo 'System Manager: build the documented example with fresh recipients'
  # Never include the walk's HOME in the flake source.
  scratch=$(mktemp -d /dev/shm/safix-walk.XXXXXXXX)
  export HOME="$scratch/home"
  export XDG_CONFIG_HOME="$HOME/.config"
  mkdir "$HOME" "$scratch/sample"
  git config --global user.email alice@example.com
  git config --global user.name alice
  package=$(nix build --no-link --print-out-paths "$repo#safix")
  export PATH="$package/bin:$PATH"
  cp repo/examples/system-manager/{archive.nix,secrets.nix,walk.sh} "$scratch/sample/"
  source=$(<repo/examples/system-manager/flake.nix)
  [[ $source == *path:../..* ]]
  cd "$scratch/sample"
  printf '%s\n' "${source/path:..\/../git+file:\/\/$repo}" >flake.nix
  head -c 48 /dev/urandom | base64 | bash ./walk.sh
fi
