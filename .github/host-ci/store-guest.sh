#!/usr/bin/env bash
# The host supplies static test drivers and the release executable, not clients.
set -euo pipefail
[[ ${SAFIX_HOST_CI:-} == disposable ]]
root=$(cd "$(dirname "$0")" && pwd)
export PATH="$root:$PATH" SAFIX_TEST_BINARY="$root/safix" SAFIX_TEST_NIX_STUB="$root/safix-nix-stub"
export SAFIX_TEST_SHIM="$root/safix-test-shim" SAFIX_TEST_STORE_MATRIX=1 SAFIX_TEST_PACKAGED_STORES=1
unset SAFIX_AGE SAFIX_AGE_KEYGEN SAFIX_SOPS SAFIX_NIX SAFIX_REPO_ROOT SAFIX_ENTRY
if command -v nix; then exit 1; fi
case $1 in
    debian)
        dpkg-query -W age keepassxc pass libsecret-tools gnome-keyring
        # Debian 13's age-keygen predates -pq and always mints a classic identity.
        export SAFIX_TEST_CLASSIC_ONLY=1
        ;;
    fedora) rpm -q age keepassxc pass gopass libsecret gnome-keyring openbao ;;
    alpine) apk list --installed age keepassxc pass gopass passage libsecret gnome-keyring openbao sops ;;
    macos)
        brew list --versions age pass gopass sops openbao
        keepassxc-cli --version
        ;;
    *) exit 2 ;;
esac
safix --version
sops --version --disable-version-check
age --version
deadline=timeout
if [[ $1 == macos ]]; then deadline=gtimeout; fi
"$deadline" -k 5 120 bash "$root/store-mapping.sh" toml
failed=0
rows=$(mktemp)
trap 'rm -f "$rows"' EXIT
probe() {
    local suite=$1 test=${2:-supported_store_contract}
    echo "checking $suite $test on $platform"
    if ! "$deadline" -k 5 120 "$root/$suite" "$test" --exact --nocapture --test-threads=1 | grep '^STORE' >> "$rows"; then
        echo "failed $1 $test on $platform"
        failed=1
    fi
}
platform=$1
probe age_dotenv
probe sops_file
probe pass_cli
probe store_cli
probe store_cli a_wrong_password_and_an_absent_entry_are_both_refusals_and_a_newline_is_lost
if [[ $1 != debian ]]; then
    probe pass_tree_cli gopass_contract
    probe openbao_cli tls::supported_store_contract
    probe openbao_cli tls::sealed_server
fi
if [[ $1 == alpine ]]; then probe pass_tree_cli; fi
if [[ $1 != macos ]]; then
    probe secret_service_cli
    probe secret_service_cli a_locked_keyring_is_refused
fi
system=x86_64-linux
if [[ $platform == macos ]]; then system=aarch64-macos; fi
awk -v platform="$system" -v distribution="$platform" -f "$root/store-results.awk" "$rows"
exit "$failed"
