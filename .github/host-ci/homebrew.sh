#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable && $(uname) == Darwin ]]
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
formula=sernl/safix/safix
brew tap sernl/safix "$PWD"
brew install "$formula"
brew test "$formula"
old=$(brew list --versions safix)
nix build -L --out-link archive .#safix-release-archive
cp archive/*.tar.gz "$RUNNER_TEMP/"
version=$(nix eval --raw .#safix-release-archive.version)
bash modules/flake/release/homebrew.sh --runner "$version"
cp "$RUNNER_TEMP/tap/Formula/safix.rb" "$(brew --repo sernl/safix)/Formula/"
brew upgrade "$formula"
brew test "$formula"
[[ $(brew list --versions safix) != "$old" ]]
prefix=$(brew --prefix)
cmp "$prefix/bin/safix" standalone/bin/safix
for name in safix age age-keygen sops; do
    sudo install -m 755 "$prefix/bin/$name" /private/var/db/safix-tools/bin/
done
brew uninstall "$formula"
test ! -e "$prefix/bin/safix"
brew untap sernl/safix
