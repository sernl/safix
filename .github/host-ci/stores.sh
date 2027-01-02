#!/usr/bin/env bash
# Only run on a disposable hosted runner. Build once, then leave Nix's PATH.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
assets=$(mktemp -d)
trap 'rm -rf "$assets"' EXIT
cp .github/host-ci/store-{guest,mapping}.sh modules/flake/checks/store-results.awk "$assets/"
cp "$(nix build --no-link --print-out-paths .#safix-standalone)/bin/safix" "$assets/"
args=()
for test in store_cli pass_cli pass_tree_cli openbao_cli secret_service_cli sops_file age_dotenv ejson_cli; do
    args+=(--test "$test")
done
if [[ $(uname) == Linux ]]; then
    target=x86_64-unknown-linux-musl
    export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
    unset RUSTC RUSTFLAGS CARGO_HOME RUSTDOC
    rustup target add "$target"
    args+=(--target "$target")
fi
cargo test --locked --no-run -p safix "${args[@]}" --message-format=json |
    jq -r 'select(.reason == "compiler-artifact" and .executable != null) | [.executable,.target.name] | @tsv' |
    while IFS=$'\t' read -r path name; do
        case $name in
            safix-nix-stub|safix-test-shim|*_cli|age_dotenv|sops_file) cp "$path" "$assets/$name" ;;
        esac
    done
if [[ $(uname) == Darwin ]]; then
    export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" HOMEBREW_NO_AUTO_UPDATE=1
    brew install age pass gopass sops openbao jq coreutils
    brew install --cask keepassxc
    export PATH="/Applications/KeePassXC.app/Contents/MacOS:$PATH"
    export SAFIX_TEST_DISK_STAGING=1
    bash "$assets/store-guest.sh" macos
    exit
fi
curl -fsSL --proto '=https' --tlsv1.2 -o "$assets/sops-release" \
    https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64
echo "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  $assets/sops-release" | sha256sum --check --strict -
chmod 755 "$assets"
failed=0
for image in debian:13 fedora:45 alpine:3.25; do
    echo "::group::$image"
    docker run --rm -i -e SAFIX_HOST_CI --tmpfs /dev/shm:exec,size=1g -e TMPDIR=/dev/shm \
        --mount "type=bind,src=$assets,dst=/tests,readonly" "$image" sh -eu <<'SH' || failed=1
. /etc/os-release
case $ID in
    debian)
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git age gnupg jq pass keepassxc libsecret-tools gnome-keyring dbus
        ;;
    fedora)
        dnf install -y git-core diffutils age gnupg2 jq pass gopass keepassxc libsecret gnome-keyring dbus-tools dbus-daemon openbao util-linux shadow-utils
        useradd -m alice
        ;;
    alpine)
        apk add --no-cache bash git age gnupg jq pass gopass passage keepassxc libsecret gnome-keyring dbus openbao sops coreutils util-linux su-exec
        adduser -D alice
        cd /home/alice
        exec su-exec alice bash /tests/store-guest.sh "$ID"
        ;;
esac
install -m 755 /tests/sops-release /usr/local/bin/sops
if [ "$ID" = fedora ]; then
    cd /home/alice
    exec runuser -u alice -- bash /tests/store-guest.sh "$ID"
fi
exec bash /tests/store-guest.sh "$ID"
SH
    echo '::endgroup::'
done
exit "$failed"
