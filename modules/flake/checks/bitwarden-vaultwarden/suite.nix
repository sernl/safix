{ pkgs, integration }:
# Compile the two drivers in the unprivileged job. Neither proprietary clients
# nor accounts are inputs of this derivation or of the exported closure.
let
  race = pkgs.writeShellScript "bw-client-race" ''
    set -euo pipefail
    if [[ $1 == --nointeraction && $2 == sync ]]; then
      if [[ -f $MARK ]]; then
        "$CLIENT" --nointeraction get item "$ITEM" |
          ${pkgs.jq}/bin/jq '.login.fido2Credentials[0].counter = "1"' |
          "$CLIENT" --nointeraction encode |
          "$CLIENT" --nointeraction edit item "$ITEM" >/dev/null
      fi
      touch "$MARK"
    fi
    exec "$CLIENT" "$@"
  '';
in
integration.overrideAttrs {
  doCheck = false;
  buildPhase = ''
    runHook preBuild
    cargo test --locked -p safix --test bitwarden --test onepassword_path --no-run --message-format json >artifacts.json
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    jq -r 'select(.reason == "compiler-artifact" and .executable != null)
            | select(.target.name | IN("bitwarden", "onepassword_path", "safix", "safix-test-shim", "safix-nix-stub"))
            | "\(.target.name)\t\(.executable)"' artifacts.json |
      while IFS=$'\t' read -r name executable; do
        install -m555 "$executable" "$out/bin/$name"
      done
    for name in safix safix-test-shim safix-nix-stub bitwarden onepassword_path; do
      test -x "$out/bin/$name"
    done
    cat > "$out/setup" <<EOF
    export SAFIX_TEST_BINARY=$out/bin/safix
    export SAFIX_TEST_SHIM=$out/bin/safix-test-shim
    export SAFIX_TEST_NIX_STUB=$out/bin/safix-nix-stub
    export SAFIX_TEST_STORE_MATRIX=1
    export SAFIX_TEST_BW_RACE=${race}
    export PATH=$out/bin:${
      pkgs.lib.makeBinPath [
        pkgs.sops
        pkgs.age
        pkgs.git
        pkgs.coreutils
        pkgs.util-linux
      ]
    }:\$PATH
    EOF
  '';
}
