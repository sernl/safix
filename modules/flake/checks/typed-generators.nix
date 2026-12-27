# Holds the typed-generator rules of ../safix/resolve.nix and ../safix/typed.nix:
# what a typed declaration projects to, and every refusal evaluation gives one.
#
# The projection is the contract with the runtime. A typed generator reaches the
# command carrying its type, its options with every default written out, and
# the role of each further output, and the definition digest covers exactly
# that; so a declaration that writes a default out and one that leaves it
# implicit must project the same record, and `explicitDefaultProjectsTheSame`
# is that claim. A script generator projects `type = null` and `options = { }`
# and nothing else moves, which `scriptProjection` pins.
#
# Each refusal is asserted twice, as `generators.nix` does: the message
# `generatorViolations` produces, against a literal, and that `generatorPlanOf`
# over that fleet throws rather than returning a plan.
#
# Severity: proven by perturbation. Dropping `typedShape` from the `structural`
# list in resolve.nix empties every typed rule's Messages field and turns its
# Fires field false; dropping `scriptShape` does the same to the two script
# rules; and changing a default in typed.nix's `readers` moves
# `passwordProjection` and `explicitDefaultProjectsTheSame` together.
# Observed one at a time with `nix build` of this check: reading
# `passphrase.words` as a plain integer in typed.nix moves
# `wordsOutOfBoundMessages` and `wordsOutOfBoundFires` alone; dropping the
# rule against publishing private material moves `privatePublishedMessages`
# and `privatePublishedFires` alone; dropping the script-field rule moves
# `scriptOnTypedMessages` and `scriptOnTypedFires` alone.
#
# The typed section of `docs/guides/generators.md` is held here too: its nix
# block is `./typed-generators/guide-keypairs.nix` byte for byte and resolves
# with no violation into the roles it describes, and its TOML blocks are the
# `guide-password` and `guide-keypairs` fixtures of `./declaration-file.nix`
# past their project and user paragraphs. Observed with `nix eval` of this
# check's two sides: one changed character in any of the three blocks moves
# `guideBlocks` alone, and giving `wg-public` the role `certificate` in the nix
# file moves `guideMessages`, `guidePlans` and `guideKeypairs` as well.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      resolve = import ../safix/resolve.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      typed =
        optionType: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = optionType; }; }
            { value = definition; }
          ];
        }).config.value;

      fixtureRecipient = "age1fixture000000000000000000000000000000000000000000000000000";

      fleetOf = private: {
        alice = typed types.profile {
          inherit private;
          recipient = fixtureRecipient;
          recoveryRecipients = { };
        };
      };

      violationsOf = private: resolve.generatorViolations { users = fleetOf private; };
      fires = value: !(builtins.tryEval (builtins.deepSeq value value)).success;
      planFires = private: fires (resolve.generatorPlanOf { users = fleetOf private; });
      placementsOf = private: (resolve.placementsOf { users = fleetOf private; }).alice;

      # alice's entries, with some of them granted to bob.
      grantedFleet = private: granted: {
        alice = typed types.profile {
          inherit private;
          recipient = fixtureRecipient;
          sharedWith.bob = lib.genAttrs granted (_: { });
        };
        bob = typed types.profile {
          recipient = "age1fixturebob0000000000000000000000000000000000000000000000000";
        };
      };
      grantedViolations =
        private: granted: resolve.generatorViolations { users = grantedFleet private granted; };

      # A typed generator with nothing but what a fixture states.
      gen = generator: { inherit generator; };

      fixtures = {
        valid = {
          wg-key = gen {
            type = "wireguard_private_key";
            files.wg-pub = {
              secret = false;
              output = "public";
            };
          };
          wg-pub = { };
          deploy = gen {
            type = "ssh_private_key";
            options = {
              algorithm = "rsa";
              comment = "deploy@example.org";
            };
            files.deploy-pub.output = "public";
          };
          deploy-pub = { };
          pw = gen { type = "password"; };
          pw-explicit = gen {
            type = "password";
            options = {
              length = 32;
              charset = "alphanumeric";
            };
          };
          tls = gen {
            type = "x509_identity";
            options.san = [
              "dns:example.org"
              "ip:192.0.2.1"
            ];
            files.tls-cert = {
              secret = false;
              output = "certificate";
            };
            files.tls-key.output = "private_key";
          };
          tls-cert = { };
          tls-key = { };
          fetched = gen {
            type = "command";
            options.command = "curl -fsS https://example.org/token";
            network = true;
            runtimeInputs = [ "curl" ];
          };
          scripted = gen {
            script = ''printf x > "$out/scripted"'';
          };
        };

        unknownOption.a = gen {
          type = "age_identity";
          options.length = 3;
        };
        outOfBound.a = gen {
          type = "password";
          options.length = 5000;
        };
        bitsWithoutRsa.a = gen {
          type = "ssh_private_key";
          options.bits = 4096;
        };
        wordsOutOfBound.a = gen {
          type = "passphrase";
          options.words = 5;
        };
        scriptOnTyped.a = gen {
          type = "hex";
          script = ''printf x > "$out/a"'';
        };
        promptsOnTyped.a = gen {
          type = "uuid";
          prompts.seed = { };
        };
        dependenciesOnTyped = {
          a = gen {
            type = "base64";
            dependencies = [ "b" ];
          };
          b = gen { type = "uuid"; };
        };
        networkOnTyped.a = gen {
          type = "passphrase";
          network = true;
        };
        runtimeInputsOnTyped.a = gen {
          type = "mnemonic";
          runtimeInputs = [ "openssl" ];
        };
        roleNotHad = {
          a = gen {
            type = "age_identity";
            files.a-pub.output = "public";
          };
          a-pub = { };
        };
        roleTwice = {
          a = gen {
            type = "openpgp_private_key";
            options.user_id = "Bot <bot@example.org>";
            files = {
              a-one.output = "fingerprint";
              a-two.output = "fingerprint";
            };
          };
          a-one = { };
          a-two = { };
        };
        privatePublished = {
          a = gen {
            type = "x509_identity";
            options.san = [ "dns:example.org" ];
            files.a-key = {
              secret = false;
              output = "private_key";
            };
          };
          a-key = { };
        };
        unroledFile = {
          a = gen {
            type = "uuid";
            files.a-other = { };
          };
          a-other = { };
        };
        roleOnScript = {
          a = gen {
            script = ''printf x > "$out/a"; printf y > "$out/a-pub"'';
            files.a-pub.output = "public";
          };
          a-pub = { };
        };
        neitherScriptNorType.a = gen { };

        conversion = {
          a-store = gen {
            type = "pkcs12_keystore";
            options = {
              key = "tls-key-pkcs8";
              certificate = "tls-cert";
              password = "store-password";
            };
          };
          tls-key-pkcs8 = gen {
            type = "reencoded_private_key";
            options = {
              key = "tls-key";
              format = "pkcs8";
            };
          };
          tls-key = { };
          tls-cert = { };
          store-password = gen { type = "password"; };
        };
        conversionDependencies = {
          a = gen {
            type = "reencoded_private_key";
            options = {
              key = "b";
              format = "pkcs8";
            };
            dependencies = [ "b" ];
          };
          b = { };
        };
        conversionUnheld.a = gen {
          type = "reencoded_private_key";
          options = {
            key = "nowhere";
            format = "pkcs8";
          };
        };
        conversionNoPassword = {
          a = gen {
            type = "pkcs12_keystore";
            options = {
              key = "b";
              certificate = "c";
            };
          };
          b = { };
          c = { };
        };
      };

      valid = placementsOf fixtures.valid;

      # The typed section of the generators guide, as fenced blocks. Its nix
      # block is `./typed-generators/guide-keypairs.nix` and is evaluated below;
      # its TOML blocks are the `guide-*` fixtures of the declaration-file check,
      # each past the two paragraphs of project and user every fixture opens
      # with, which both resolvers read there.
      sectionOf =
        heading:
        let
          after = lib.last (
            lib.splitString "\n## ${heading}\n" (builtins.readFile ../../../docs/guides/generators.md)
          );
        in
        lib.head (lib.splitString "\n## " after);
      blockOf =
        part:
        let
          lines = lib.splitString "\n" part;
        in
        {
          language = lib.head lines;
          body = lib.concatStringsSep "\n" (lib.tail lines);
        };
      blocksOf =
        heading:
        let
          fences = lib.splitString "```" (sectionOf heading);
        in
        lib.filter (block: block.language != "console") (
          lib.genList (index: blockOf (lib.elemAt fences (2 * index + 1))) ((lib.length fences - 1) / 2)
        );
      guideBlocks = blocksOf "Typed generators";
      conversionFleet = (import ./typed-generators/guide-conversions.nix).flake.safix.users.alice.private;
      fixtureBlock =
        name:
        lib.concatStringsSep "\n\n" (
          lib.drop 2 (
            lib.splitString "\n\n" (builtins.readFile ./declaration-file/fixtures/${name}/safix.toml)
          )
        );
      guideFleet = (import ./typed-generators/guide-keypairs.nix).flake.safix.users.alice.private;
      guidePlacements = placementsOf guideFleet;
      rolesOf = placement: {
        inherit (placement.generator) type;
        roles = lib.mapAttrs (_: file: file.output) placement.generator.files;
      };
    in
    {
      checks.safix-typed-generators = mkStructuralCheck {
        name = "safix-typed-generators";
        actual = {
          validMessages = violationsOf fixtures.valid;
          validPlans = !(planFires fixtures.valid);

          passwordProjection = {
            inherit (valid.pw.generator) type options script;
          };
          explicitDefaultProjectsTheSame = valid.pw.generator.options == valid.pw-explicit.generator.options;
          sshProjection = {
            inherit (valid.deploy.generator) type options;
            roles = lib.mapAttrs (_: file: file.output) valid.deploy.generator.files;
          };
          x509Projection = {
            inherit (valid.tls.generator) options runtimeInputs;
            roles = lib.mapAttrs (_: file: file.output) valid.tls.generator.files;
          };
          commandProjection = {
            inherit (valid.fetched.generator)
              options
              runtimeInputs
              network
              script
              ;
          };
          publicPaths = resolve.publicPathsOf { users = fleetOf fixtures.valid; };
          scriptProjection = {
            inherit (valid.scripted.generator) type options;
            roles = lib.mapAttrs (_: file: file.output) valid.scripted.generator.files;
          };

          unknownOptionMessages = violationsOf fixtures.unknownOption;
          unknownOptionFires = planFires fixtures.unknownOption;
          outOfBoundMessages = violationsOf fixtures.outOfBound;
          outOfBoundFires = planFires fixtures.outOfBound;
          wordsOutOfBoundMessages = violationsOf fixtures.wordsOutOfBound;
          wordsOutOfBoundFires = planFires fixtures.wordsOutOfBound;
          bitsWithoutRsaMessages = violationsOf fixtures.bitsWithoutRsa;
          bitsWithoutRsaFires = planFires fixtures.bitsWithoutRsa;
          scriptOnTypedMessages = violationsOf fixtures.scriptOnTyped;
          scriptOnTypedFires = planFires fixtures.scriptOnTyped;
          promptsOnTypedMessages = violationsOf fixtures.promptsOnTyped;
          promptsOnTypedFires = planFires fixtures.promptsOnTyped;
          dependenciesOnTypedMessages = violationsOf fixtures.dependenciesOnTyped;
          dependenciesOnTypedFires = planFires fixtures.dependenciesOnTyped;
          networkOnTypedMessages = violationsOf fixtures.networkOnTyped;
          networkOnTypedFires = planFires fixtures.networkOnTyped;
          runtimeInputsOnTypedMessages = violationsOf fixtures.runtimeInputsOnTyped;
          runtimeInputsOnTypedFires = planFires fixtures.runtimeInputsOnTyped;
          roleNotHadMessages = violationsOf fixtures.roleNotHad;
          roleNotHadFires = planFires fixtures.roleNotHad;
          roleTwiceMessages = violationsOf fixtures.roleTwice;
          roleTwiceFires = planFires fixtures.roleTwice;
          privatePublishedMessages = violationsOf fixtures.privatePublished;
          privatePublishedFires = planFires fixtures.privatePublished;
          unroledFileMessages = violationsOf fixtures.unroledFile;
          unroledFileFires = planFires fixtures.unroledFile;
          roleOnScriptMessages = violationsOf fixtures.roleOnScript;
          roleOnScriptFires = planFires fixtures.roleOnScript;
          neitherScriptNorTypeMessages = violationsOf fixtures.neitherScriptNorType;
          neitherScriptNorTypeFires = planFires fixtures.neitherScriptNorType;

          conversionMessages = violationsOf fixtures.conversion;
          conversionProjection = {
            inherit ((placementsOf fixtures.conversion).a-store.generator)
              dependencies
              options
              runtimeInputs
              ;
          };
          conversionOrder = (resolve.generatorPlanOf { users = fleetOf fixtures.conversion; }).alice.order;
          conversionDependenciesMessages = violationsOf fixtures.conversionDependencies;
          conversionUnheldFires = planFires fixtures.conversionUnheld;
          conversionNoPasswordMessages = violationsOf fixtures.conversionNoPassword;
          conversionNoPasswordFires = planFires fixtures.conversionNoPassword;
          # The keystore alone reaches bob, then the keystore and everything
          # in it.
          conversionWidenedMessages = grantedViolations fixtures.conversion [ "a-store" ];
          conversionGrantedMessages = grantedViolations fixtures.conversion [
            "a-store"
            "tls-key"
            "tls-key-pkcs8"
            "tls-cert"
            "store-password"
          ];

          conversionBlocks = blocksOf "Keystores and key formats";
          conversionGuideMessages = violationsOf conversionFleet;
          conversionGuidePlans = !(planFires conversionFleet);

          inherit guideBlocks;
          guideMessages = violationsOf guideFleet;
          guidePlans = !(planFires guideFleet);
          guideKeypairs = {
            wg-key = rolesOf guidePlacements.wg-key;
            deploy-key = rolesOf guidePlacements.deploy-key;
          };
        };
        expected =
          let
            at = "flake.safix.users.alice's generator on 'a'";
          in
          {
            validMessages = [ ];
            validPlans = true;

            passwordProjection = {
              type = "password";
              options = {
                charset = "alphanumeric";
                length = 32;
              };
              script = "";
            };
            explicitDefaultProjectsTheSame = true;
            sshProjection = {
              type = "ssh_private_key";
              options = {
                algorithm = "rsa";
                bits = 3072;
                comment = "deploy@example.org";
              };
              roles.deploy-pub = "public";
            };
            x509Projection = {
              options = {
                algorithm = "p256";
                issuer = "self_signed";
                san = [
                  "dns:example.org"
                  "ip:192.0.2.1"
                ];
                usages = [ "server_auth" ];
                valid_for = "30d";
              };
              runtimeInputs = [
                "openssl"
                "coreutils"
              ];
              roles = {
                tls-cert = "certificate";
                tls-key = "private_key";
              };
            };
            commandProjection = {
              options.command = "curl -fsS https://example.org/token";
              runtimeInputs = [ "curl" ];
              network = true;
              script = "";
            };
            publicPaths = [
              "public/safix/users/alice/tls-cert/value"
              "public/safix/users/alice/wg-pub/value"
            ];
            scriptProjection = {
              type = null;
              options = { };
              roles = { };
            };

            unknownOptionMessages = [ "${at}: age_identity takes no option 'length'; it takes hybrid" ];
            unknownOptionFires = true;
            outOfBoundMessages = [
              "${at}: password.length must be from 1 to 4096; 5000 is outside that bound"
            ];
            outOfBoundFires = true;
            wordsOutOfBoundMessages = [
              "${at}: passphrase.words must be from 6 to 32; 5 is outside that bound"
            ];
            wordsOutOfBoundFires = true;
            bitsWithoutRsaMessages = [ "${at}: ssh_private_key.bits is valid only with algorithm = \"rsa\"" ];
            bitsWithoutRsaFires = true;
            scriptOnTypedMessages = [
              "${at} is a typed hex generator and takes no script; a script generator is one with no type"
            ];
            scriptOnTypedFires = true;
            promptsOnTypedMessages = [
              "${at} is a typed uuid generator and takes no prompts; a declaration that needs prompts is a script generator"
            ];
            promptsOnTypedFires = true;
            dependenciesOnTypedMessages = [
              "${at} is a typed base64 generator and takes no dependencies; a declaration that reads another value is a script generator"
            ];
            dependenciesOnTypedFires = true;
            networkOnTypedMessages = [
              "${at} is a typed passphrase generator and takes no network grant; only command runs a fragment of its own"
            ];
            networkOnTypedFires = true;
            runtimeInputsOnTypedMessages = [
              "${at} is a typed mnemonic generator and takes no runtimeInputs; only command runs a fragment of its own"
            ];
            runtimeInputsOnTypedFires = true;
            roleNotHadMessages = [
              "${at} gives 'a-pub' the output role 'public', which type age_identity does not have; it has recipient"
            ];
            roleNotHadFires = true;
            roleTwiceMessages = [
              "${at} names the output role 'fingerprint' on more than one file: 'a-one' and 'a-two'"
            ];
            roleTwiceFires = true;
            privatePublishedMessages = [
              "${at} publishes 'a-key' with secret = false, but its role 'private_key' is private material and stays encrypted"
            ];
            privatePublishedFires = true;
            unroledFileMessages = [
              "${at} names 'a-other' in its files without an output role; type uuid writes no further output"
            ];
            unroledFileFires = true;
            roleOnScriptMessages = [
              "${at} gives 'a-pub' the output role 'public', but roles belong to typed generators; a script writes $out/a-pub itself"
            ];
            roleOnScriptFires = true;
            neitherScriptNorTypeMessages = [
              "${at} declares neither a script nor a type, so it would mint nothing"
            ];
            neitherScriptNorTypeFires = true;

            conversionMessages = [ ];
            conversionProjection = {
              dependencies = [
                "tls-key-pkcs8"
                "tls-cert"
                "store-password"
              ];
              options = {
                key = "tls-key-pkcs8";
                certificate = "tls-cert";
                password = "store-password";
                empty_password = false;
              };
              runtimeInputs = [ "coreutils" ];
            };
            conversionOrder = [
              "store-password"
              "tls-key-pkcs8"
              "a-store"
            ];
            conversionDependenciesMessages = [
              "${at} is a typed reencoded_private_key generator and takes no dependencies; the entries it reads are the ones its options name"
            ];
            conversionUnheldFires = true;
            conversionNoPasswordMessages = [
              "${at}: pkcs12_keystore requires password, or empty_password = true for a keystore anyone who reads it can open"
            ];
            conversionNoPasswordFires = true;
            conversionWidenedMessages =
              map
                (
                  source:
                  "flake.safix.users.alice's generator on 'a-store' derives its value from '${source}' and is read by bob, who cannot read '${source}'; a derived value reaches nobody its sources do not reach"
                )
                [
                  "tls-key-pkcs8"
                  "tls-cert"
                  "store-password"
                ];
            conversionGrantedMessages = [ ];

            conversionBlocks = [
              {
                language = "toml";
                body = fixtureBlock "guide-conversions";
              }
              {
                language = "nix";
                body = builtins.readFile ./typed-generators/guide-conversions.nix;
              }
            ];
            conversionGuideMessages = [ ];
            conversionGuidePlans = true;

            guideBlocks = [
              {
                language = "toml";
                body = fixtureBlock "guide-password";
              }
              {
                language = "nix";
                body = builtins.readFile ./typed-generators/guide-keypairs.nix;
              }
              {
                language = "toml";
                body = fixtureBlock "guide-keypairs";
              }
            ];
            guideMessages = [ ];
            guidePlans = true;
            guideKeypairs = {
              wg-key = {
                type = "wireguard_private_key";
                roles.wg-public = "public";
              };
              deploy-key = {
                type = "ssh_private_key";
                roles.deploy-key-pub = "public";
              };
            };
          };
      };
    };
}
