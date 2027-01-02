#!/usr/bin/env bash
# Use the release packages where available and the static binary on Alpine.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
nix build -L --no-link .#checks.x86_64-linux.safix-release-static
nix build -L --out-link "$work/packages" .#safix-release-packages
nix build -L --out-link "$work/binary" .#safix-standalone
mkdir "$work/fixture"
cp "$work"/packages/*.{deb,rpm} "$work/binary/bin/safix" .github/host-ci/add.sh "$work/fixture/"
cd "$work/fixture"
curl -fsSL --proto '=https' --tlsv1.2 -o sops https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64
echo 'e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  sops' | sha256sum --check --strict -
chmod 755 sops
if [[ $# == 0 ]]; then set -- debian:stable ubuntu:24.04 fedora:latest alpine:latest; fi
for image in "$@"; do
    echo "::group::$image"
    docker run --rm -i -v "$PWD:/fixture:ro" "$image" sh -eu <<'SH'
case "$(. /etc/os-release; echo "$ID")" in
    alpine)
        apk add --no-cache bash age git openssh-client diffutils
        cp /fixture/safix /usr/local/bin/safix
        ;;
    fedora) dnf -y install /fixture/*.rpm git-core age openssh-clients diffutils ;;
    *)
        apt-get -qq update
        DEBIAN_FRONTEND=noninteractive apt-get -qq install -y /fixture/*.deb git age openssh-client diffutils
        ;;
esac
cmp "$(command -v safix)" /fixture/safix
cp /fixture/sops /usr/local/bin/sops
TMPDIR=/dev/shm bash /fixture/add.sh
SH
    echo '::endgroup::'
done
