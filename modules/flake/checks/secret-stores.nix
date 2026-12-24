# The secret-server targets, driven against real servers.
#
# OpenBao is free software in nixpkgs and `bao server -dev` serves on loopback
# with no network and no account, so `checks.safix-openbao-cli` runs
# `crates/safix/tests/openbao_cli.rs` with the real `bao` on the path. The test
# starts its own servers on ports it picks, each with a `HOME` of its own, and
# presents the root token this check sets in `BAO_TOKEN`.
# `SAFIX_TEST_REQUIRE_OPENBAO` turns a missing client into a failure, so the
# check cannot pass having asserted nothing.
#
# HashiCorp Vault is not driven here: `vault` is unfree, and this flake
# evaluates nixpkgs without an unfree allowance. The backend sends the two
# clients the same documented `kv` vectors, and the docs say the Vault half is
# unobserved.
#
# AWS has no self-hostable service, but moto is a free emulator of its APIs in
# nixpkgs, and the real AWS CLI talks to it through `--endpoint-url`. So
# `checks.safix-aws-cli` runs `crates/safix/tests/aws_cli.rs` with the real
# `aws` and `moto_server` on the path, under moto's fixture credentials, and a
# config file whose one profile has no credentials, for the signed-out case.
# What it observes is the client's handling of safix's vectors and moto's
# model of the services, not AWS itself.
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
      withServer =
        tools: environment: name: target:
        (integration.runOneWith tools config.checks.safix-integration name target "").overrideAttrs
          (old: {
            env = old.env // environment;
          });
    in
    lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
      checks.safix-openbao-cli = withServer [ pkgs.openbao ] {
        BAO_TOKEN = "safix-check-root";
        SAFIX_TEST_REQUIRE_OPENBAO = "1";
      } "safix-openbao-cli" "openbao_cli";

      checks.safix-aws-cli =
        withServer
          [
            pkgs.awscli2
            (pkgs.python3.withPackages (ps: [ ps.moto ] ++ ps.moto.optional-dependencies.server))
          ]
          {
            AWS_ACCESS_KEY_ID = "testing";
            AWS_SECRET_ACCESS_KEY = "testing";
            AWS_DEFAULT_REGION = "us-east-1";
            AWS_CONFIG_FILE = builtins.toFile "aws-config" ''
              [profile nocreds]
              region = us-east-1
            '';
            AWS_SHARED_CREDENTIALS_FILE = "/dev/null";
            SAFIX_TEST_REQUIRE_AWS = "1";
          }
          "safix-aws-cli"
          "aws_cli";
    };
}
