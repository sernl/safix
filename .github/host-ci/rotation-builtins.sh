#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
SAFIX_TEST_SQL_BIN=$(nix build --impure --no-link --print-out-paths --expr '
  let pkgs = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  in pkgs.buildEnv { name = "database-tools"; paths = with pkgs; [ postgresql openssl ] ++ lib.optional stdenv.isLinux mariadb; }')/bin
export SAFIX_TEST_SQL_BIN
case $1 in
    debian) exec bash .github/host-ci/boot-distro.sh debian rotation ;;
    nixos | macos) exec bash .github/host-ci/rotation-machine.sh "$1" ;;
    *) exit 2 ;;
esac
