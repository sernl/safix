# The passbolt target against the real client.
#
# `safix-passbolt-client` runs `crates/safix/tests/passbolt_client.rs`: safix
# pulling through the `passbolt` nixpkgs packages, which logs in with a key made
# for the test and decrypts what a server inside the test sends it over the
# loopback interface. How a Passbolt server itself answers is not observed.
#
# Linux only: a darwin build's sandbox may refuse the loopback listener, and the
# client was not run there.
{ ... }:
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };
    in
    lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
      checks.safix-passbolt-client =
        (integration.runOne config.checks.safix-integration "safix-passbolt-client" "passbolt_client" "")
        .overrideAttrs
          (old: {
            env = old.env // {
              SAFIX_TEST_PASSBOLT = lib.getExe' pkgs.go-passbolt-cli "passbolt";
              SAFIX_TEST_REQUIRE_PASSBOLT = "1";
            };
          });
    };
}
