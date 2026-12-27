# Certificates and keys converted at delivery and at installation.
#
# `safix-key-formats` and `safix-installer-key-formats` run the integration
# tests that compare what safix delivers and installs with what `openssl`
# writes from the same material. Nothing else in the suite reads `openssl`, so
# it is carried here alone, and `SAFIX_TEST_REQUIRE_TOOLS` turns its absence
# into a failure rather than a skip.
#
# `safix-converted-secrets` evaluates `safix.convertedSecrets` through the
# options and the resolution every scope shares, over the host file
# docs/guides/certificates-and-keys.md shows, at system and at home scope. It
# holds that a converted entry reads the document, key and ciphertext format of
# its source, that a manifest names a conversion only where one is declared,
# and that each misuse is refused at evaluation. `safix-darwin-module` holds the option
# on a real nix-darwin system.
# Drill: `convertedEntries` reading the key under the source's name rather than
# under the source's `key` turns the converted rows red.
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
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      withOpenssl =
        name: target: test:
        (integration.runOneWith [ pkgs.openssl ] config.checks.safix-integration name target test)
        .overrideAttrs
          (old: {
            env = old.env // {
              SAFIX_TEST_REQUIRE_TOOLS = "1";
            };
          });

      evaluate =
        scope: module:
        let
          common = import ../../consume/common.nix { inherit lib scope; };
        in
        lib.mapAttrs (_: common.entryManifest)
          (lib.evalModules {
            modules = [
              (
                { config, ... }:
                let
                  cfg = config.safix;
                in
                {
                  options.safix =
                    common.sharedOptions {
                      inherit cfg;
                      userDefault = null;
                      userDefaultText = null;
                      hostnameDefault = "host";
                      hostnameDefaultText = null;
                      secretsType = lib.types.attrsOf (common.secretEntryType { inherit cfg; });
                    }
                    // {
                      installer = {
                        symlinkPath = lib.mkOption { default = "/run/safix"; };
                        secretsMountPoint = lib.mkOption { default = "/run/safix.d"; };
                      };
                    };
                  config.safix.secrets = common.resolvedFor {
                    inherit cfg;
                    target = config;
                  };
                }
              )
              module
            ];
          }).config.safix.secrets;

      document = ./fixture-policy.yaml;
      source = {
        safix.importedSecrets.tls = {
          sopsFile = document;
          format = "json";
          key = "web/tls";
        };
      };
      host = {
        imports = [
          source
          ./declaration-file/fixtures/guide-key-formats/host.nix
        ];
      };

      viewOf =
        entry:
        {
          inherit (entry)
            format
            key
            path
            mode
            restartUnits
            ;
          sameDocument = entry.sopsFile == document;
        }
        // lib.optionalAttrs (entry ? conversion) { inherit (entry) conversion; };

      reads = {
        format = "json";
        key = "web/tls";
        mode = "0400";
        restartUnits = [ ];
        sameDocument = true;
      };
      expected = {
        tls = reads // {
          path = "/run/safix/tls";
        };
        "tls-chain.pem" = reads // {
          path = "/run/safix/tls-chain.pem";
          mode = "0444";
          conversion = {
            type = "x509_certificate_chain";
            format = "pem";
          };
        };
        "tls.der" = reads // {
          path = "/run/safix/tls.der";
          restartUnits = [ "gateway.service" ];
          conversion = {
            type = "x509_certificate";
            format = "der";
          };
        };
        "tls-key.pem" = reads // {
          path = "/run/safix/tls-key.pem";
          conversion = {
            type = "pkcs8_private_key";
            format = "pem";
          };
        };
      };

      refuses =
        convertedSecrets:
        !(builtins.tryEval (
          builtins.deepSeq (evaluate "system" {
            imports = [ source ];
            safix = { inherit convertedSecrets; };
          }) true
        )).success;
      leaf = {
        from = "tls";
        type = "x509_certificate";
      };
    in
    {
      checks = {
        safix-key-formats = withOpenssl "safix-key-formats" "key_formats" "";
        safix-installer-key-formats =
          withOpenssl "safix-installer-key-formats" "install"
            "converted_entries_install_what_openssl_writes_and_a_refusal_keeps_the_generation";

        safix-converted-secrets = mkStructuralCheck {
          name = "safix-converted-secrets";
          actual = {
            system = lib.mapAttrs (_: viewOf) (evaluate "system" host);
            home = lib.mapAttrs (_: viewOf) (evaluate "home" host);
            refused = lib.mapAttrs (_: refuses) {
              control."leaf.pem" = leaf;
              nameTaken.tls = leaf;
              unknownSource.leaf = leaf // {
                from = "missing";
              };
              convertedSource = {
                leaf = leaf;
                again = leaf // {
                  from = "leaf";
                };
              };
              chainAsDer.chain = leaf // {
                type = "x509_certificate_chain";
                format = "der";
              };
              archive.p12 = leaf // {
                type = "pkcs12";
              };
              ciphertextFormat.leaf = leaf // {
                format = "yaml";
              };
            };
          };
          expected = {
            system = expected;
            home = expected;
            refused = {
              control = false;
              nameTaken = true;
              unknownSource = true;
              convertedSource = true;
              chainAsDer = true;
              archive = true;
              ciphertextFormat = true;
            };
          };
        };
      };
    };
}
