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
(
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    export HOME=$work PATH="$prefix/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    export SAFIX_AGE_KEY_FILE=$work/operator.txt
    unset SAFIX_REPO_ROOT SAFIX_ENTRY SAFIX_NIX SAFIX_SOPS SAFIX_AGE SAFIX_AGE_KEYGEN
    age-keygen -o "$SAFIX_AGE_KEY_FILE" 2>/dev/null
    mkdir "$work/repo"
    cd "$work/repo"
    git init -q
    git config user.name test
    git config user.email test@example.invalid
    cat >safix.toml <<EOF
[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y "$SAFIX_AGE_KEY_FILE")"
[profiles.default]
TOKEN = { held_by = "alice" }
EOF
    git add safix.toml
    git commit -qm declare
    safix fix --yes
    git add -A
    git commit --allow-empty -qm policy
    head -c 24 /dev/urandom | base64 | tr -d '\n' | safix set alice token
    size=$(safix get alice token | wc -c)
    test "$size" -eq 32
)
for name in safix age age-keygen sops; do
    sudo install -m 755 "$prefix/bin/$name" /private/var/db/safix-tools/bin/
done
brew uninstall --force "$formula"
test ! -e "$prefix/bin/safix"
brew untap sernl/safix
