#!/usr/bin/env bash
# Installs what the CI guide's jobs need on a runner without nix: safix built
# from this checkout, and sops and age from their own releases at the versions
# README.md names, each checked against its digest before it is installed.
#
# Building from the checkout is what makes the job exercise the commit it runs
# on. A person following the guide after 0.5.2 installs the release binary
# instead, as README.md describes.
set -euo pipefail

sops_version=3.13.3
sops_sha256=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
age_version=1.3.2
age_sha256=cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10
rust_version=1.99

if [ "$(uname -sm)" != "Linux x86_64" ]; then
  echo "install.sh: only the linux amd64 releases are pinned here, not $(uname -sm)" >&2
  exit 1
fi

bin=$HOME/.local/bin
mkdir -p "$bin"
download=$(mktemp -d)

curl -fsSL --proto '=https' --tlsv1.2 -o "$download/sops" \
  "https://github.com/getsops/sops/releases/download/v${sops_version}/sops-v${sops_version}.linux.amd64"
echo "$sops_sha256  $download/sops" | sha256sum --check --strict -
install -m 0755 "$download/sops" "$bin/sops"

curl -fsSL --proto '=https' --tlsv1.2 -o "$download/age.tar.gz" \
  "https://github.com/FiloSottile/age/releases/download/v${age_version}/age-v${age_version}-linux-amd64.tar.gz"
echo "$age_sha256  $download/age.tar.gz" | sha256sum --check --strict -
tar -xzf "$download/age.tar.gz" -C "$download"
install -m 0755 "$download/age/age" "$download/age/age-keygen" "$bin/"

rustup toolchain install "$rust_version" --profile minimal
cargo "+$rust_version" install --locked --path crates/safix --bin safix --root "$HOME/.local"

echo "$bin" >>"$GITHUB_PATH"
"$bin/safix" --version
"$bin/sops" --version --disable-version-check
"$bin/age" --version
