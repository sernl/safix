#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${SAFIX_HOST_CI:-} == disposable ]]
nix build -L --out-link standalone .#safix-standalone
if [[ $(uname -s) == Linux && $(uname -m) == aarch64 ]]; then exit 0; fi
bin=/usr/local/bin
if [[ $(uname) == Darwin ]]; then bin=/private/var/db/safix-tools/bin; fi
sudo install -d -m 755 "$bin"
sudo install -m 755 standalone/bin/safix "$bin/safix"
if [[ $(uname) == Linux ]]; then
    sudo apt-get update -q
    sudo apt-get install -y age openssh-server
    curl -fsSL --proto '=https' --tlsv1.2 -o "$RUNNER_TEMP/sops" \
        https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64
    echo "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  $RUNNER_TEMP/sops" | sha256sum --check --strict -
    sudo install -m 755 "$RUNNER_TEMP/sops" /usr/local/bin/sops
else
    brew install age sops
    for name in age age-keygen sops; do
        sudo install -m 755 "$(brew --prefix)/bin/$name" "$bin/$name"
    done
fi
