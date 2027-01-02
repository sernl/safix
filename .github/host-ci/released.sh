#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
stem=safix-0.10.1-x86_64-unknown-linux-musl
curl -fsSL --proto '=https' -o "$1/release.tar.gz" \
    "https://github.com/sernl/safix/releases/download/v0.10.1/$stem.tar.gz"
printf '503079b1ff868ada836f9da2886911f5235e8121b009733f39c2955b56ed1e58  %s\n' "$1/release.tar.gz" | sha256sum -c -
tar -xzf "$1/release.tar.gz" -C "$1" "$stem/safix"
mv "$1/$stem/safix" "$1/released"
