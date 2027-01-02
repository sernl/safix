# Builds the rust workspace and carries every promise the rust half makes as a
# check of this flake.
#
# `packages.safix` is this binary, and now the only one. It became this binary
# when the differential harness had compared every subcommand the shell runtime
# had against it on standard output, standard error, exit code and effect on the
# repository, with the divergences it did find recorded and pinned rather than
# reconciled; `CHANGELOG.md` records that and names the commit it was green at.
#
# Keeping the oracle alive would not have preserved that evidence. A comparison's
# result is a fact about a state of the tree, which is what version control
# holds; a retained oracle produces a new fact on each run about a pair of
# runtimes only one of which anyone runs. What replaced it is
# `checks.safix-integration` below and the checks that name one of its tests:
# claims against literals rather than against a second implementation.
#
# The advisory scan is a check of its own rather than a fourth `cargo-deny`
# section. The advisory database is a network resource and the build sandbox has
# none, so `cargo-deny` runs bans, licences and sources offline over the vendored
# graph, and the scan reads a database pinned in `flake.lock`. Splitting them
# also means a newly published advisory reddens exactly one check, on a lock
# update, rather than at an unrelated moment.
#
# Formatting is owned by `safix-rs-fmt` rather than by treefmt, so that the
# rust sources have one formatting authority and it is the one the workspace's
# own `rustfmt.toml` configures.
{ inputs, ... }:
{
  perSystem =
    { config, pkgs, ... }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      gnupg = pkgs.gnupg.override {
        guiSupport = true;
        pinentry = pkgs.pinentry-curses;
      };

      common = {
        # Keep Cargo sources and the hand-written installer manifest fixture
        # embedded by the integration suite. Nix modules and docs stay outside
        # the Rust build input.
        src = pkgs.lib.cleanSourceWith {
          src = ../..;
          name = "source";
          filter =
            path: type:
            (builtins.match ".*/tests/support/[^/]*\\.json$" path != null)
            # The committed JSON Schemas the command embeds for `safix schema`.
            || (builtins.match ".*/schema(/[^/]*\\.schema\\.json)?$" path != null)
            # The OpenRPC document `safix provider` returns from `rpc.discover`.
            || (builtins.match ".*/schema/secretspec-provider\\.openrpc\\.json$" path != null)
            # The committed fuzz seeds, fuzz regressions and property-test
            # regressions `safix-rs-test` replays; its replay test fails on an
            # empty seed directory, so dropping these is a red check.
            || (builtins.match ".*/fuzz/(corpus|regressions)(/.*)?$" path != null)
            || (builtins.match ".*/proptest-regressions(/.*)?$" path != null)
            # The shell completion scripts `safix completions` embeds.
            || (builtins.match ".*/src/complete/(safix\\.(bash|fish|nu)|_safix)$" path != null)
            # The recipient-policy header the Rust declaration-file resolver embeds.
            || (builtins.match ".*/src/declaration_file/policy-header\\.txt$" path != null)
            # The vendored BIP-39 word list and its provenance record, and the
            # `x509_identity` fragment, which the typed generators embed.
            || (builtins.match ".*/crates/safix-core/data(/bip39-english\\.(txt|source))?$" path != null)
            || (builtins.match ".*/src/typed/x509\\.sh$" path != null)
            || (builtins.match ".*/src/service_rotation/.*\\.sh$" path != null)
            || (builtins.match ".*/src/host/dracut\\.conf$" path != null)
            || (builtins.match ".*/src/host/boot/keyscript$" path != null)
            # The dotenv cases the import reader's corpus test reads; it fails
            # on a corpus with fewer than twenty cases.
            || (builtins.match ".*/tests/corpus(/.*)?$" path != null)
            || (craneLib.filterCargoSources path type);
        };

        # Named here rather than read from the root manifest, which is a virtual
        # workspace and carries no package to read a name from. The version is
        # read from the workspace field so a release bump cannot miss it.
        pname = "safix-rs";
        version = (builtins.fromTOML (builtins.readFile ../../Cargo.toml)).workspace.package.version;

        strictDeps = true;

        # Nothing to link against. The runtime drives sops, git and nix as
        # subprocesses and links none of them, which is what keeps the
        # cryptographic surface an upstream one.
        buildInputs = [ ];
      };

      cargoArtifacts = craneLib.buildDepsOnly common;

      withArtifacts = common // {
        inherit cargoArtifacts;
      };

      integration = import ./checks/integration.nix { inherit pkgs; };

      # Appended after the operator's `PATH` rather than prefixed, so an
      # operator's own plugin is found first and this one is the fallback. There
      # is deliberately no `SAFIX_AGE_PLUGIN_YUBIKEY` default: sops finds the
      # plugin on `PATH` only, and a default would let `enroll` generate a card
      # identity with this plugin while sops wraps to it with the operator's.
      # Without one, `enroll` and sops resolve the same binary.
      plugins =
        pkgs.lib.optionals (pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform pkgs.age-plugin-yubikey)
          [
            pkgs.age-plugin-yubikey
          ];
    in
    {
      packages.safix = craneLib.buildPackage (
        withArtifacts
        // {
          # The tests are their own check, so the package build does not run
          # them twice.
          doCheck = false;
          SAFIX_SSH_KEYGEN = "${pkgs.openssh}/bin/ssh-keygen";
          nativeBuildInputs = [
            pkgs.makeWrapper
            pkgs.installShellFiles
          ];
          # The scripts are printed by the binary itself, so the installed files
          # are the ones `safix completions <shell>` prints and cannot drift
          # from them. Running the binary here is why the guard exists: a cross
          # build cannot execute what it built, and ships without the files
          # rather than failing. The binary is not wrapped yet at this point
          # (`postFixup` wraps it), which is fine: printing a script reaches no
          # tool.
          postInstall = pkgs.lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform) ''
            installShellCompletion --cmd safix \
              --bash <("$out/bin/safix" completions bash) \
              --zsh <("$out/bin/safix" completions zsh) \
              --fish <("$out/bin/safix" completions fish) \
              --nushell <("$out/bin/safix" completions nushell)
          '';
          postFixup = ''
            wrapProgram "$out/bin/safix" \
              --prefix PATH : ${
                pkgs.lib.makeBinPath (
                  [
                    pkgs.bash
                    pkgs.coreutils
                    pkgs.age
                    pkgs.sops
                    gnupg
                    pkgs.openssh
                    pkgs.openssl
                    pkgs.ssh-to-age
                    pkgs.gitMinimal
                    pkgs.nix
                  ]
                  # Both conversions and native generator fragments need bubblewrap.
                  ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.bubblewrap
                )
              } \
              --set-default SAFIX_AGE ${pkgs.age}/bin/age \
              --set-default SAFIX_AGE_KEYGEN ${pkgs.age}/bin/age-keygen \
              --set-default SAFIX_SOPS ${pkgs.sops}/bin/sops \
              --set-default SAFIX_GPG ${gnupg}/bin/gpg \
              --set-default SAFIX_GPGCONF ${gnupg}/bin/gpgconf \
              --set-default SAFIX_SSH_TO_AGE ${pkgs.ssh-to-age}/bin/ssh-to-age \
              --set-default SAFIX_OPENSSL ${pkgs.openssl.bin}/bin/openssl \
              ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "--set-default SAFIX_BWRAP ${pkgs.bubblewrap}/bin/bwrap"} \
              ${pkgs.lib.optionalString (plugins != [ ]) "--suffix PATH : ${pkgs.lib.makeBinPath plugins}"}
          '';

          # The command with further age plugins on its `PATH`, for a
          # repository whose `flake.safix.agePlugins` names plugins nixpkgs
          # packages: `packages.safix.withAgePlugins [ pkgs.age-plugin-tpm ]`.
          # A recipient of a plugin is decrypted and encrypted to by running
          # `age-plugin-<name>` from `PATH`, so this is where the declared set
          # meets the binaries; the set itself stays in the declarations.
          passthru.withAgePlugins =
            extra:
            pkgs.symlinkJoin {
              name = "safix-with-age-plugins";
              paths = [ config.packages.safix ];
              nativeBuildInputs = [ pkgs.makeWrapper ];
              postBuild = ''
                rm "$out/bin/safix"
                makeWrapper ${config.packages.safix}/bin/safix "$out/bin/safix" \
                  --suffix PATH : ${pkgs.lib.makeBinPath extra}
              '';
              meta.mainProgram = "safix";
            };

          meta.description = "Declaration-driven secrets, protected identity custody and verified encrypted migration";
          meta.mainProgram = "safix";
        }
      );

      checks = {
        safix-rs-build = config.packages.safix;

        # The in-crate tests alone. `--lib --bins` rather than everything,
        # because the integration suite needs the wider backend set this
        # derivation has no other reason to carry, and a fast check over the
        # pure logic is worth keeping separable from one that mints keys and
        # runs sops. `git` is added to `nativeBuildInputs` because `git.rs`'s
        # own `commit_two_roots` unit tests drive a real git binary directly,
        # rather than through the runtime's `SAFIX_GIT`-overridable lookup,
        # so there is no way to point them at a stub instead. `coreutils` is
        # named rather than left to the standard environment because its
        # `sha256sum` and `base64` are the references `safix_core::fuzzing`
        # compares the hand-written digest and codec against. `curl` is the
        # real one the configuration written for curl is held to, over loopback,
        # which a darwin sandbox does not open.
        safix-rs-test = craneLib.cargoTest (
          withArtifacts
          // {
            cargoTestExtraArgs = "--lib --bins";
            nativeBuildInputs = [
              pkgs.git
              pkgs.openssh
              pkgs.coreutils
            ]
            ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.curl;
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            SAFIX_TEST_REQUIRE_CURL = "1";
          }
        );

        # The integration suite: compiled once, run whole, and left in the output
        # so that every check naming one behavioural mode runs one test of this
        # build rather than compiling its own.
        #
        # `HOME` is the build directory because git refuses to record a commit
        # without somewhere to look for a configuration, and the fixtures commit.
        # The suite stages plaintext on `/dev/shm`, which the sandbox provides as
        # tmpfs; it refuses rather than staging on disk if that is ever untrue.
        safix-integration = craneLib.mkCargoDerivation (
          withArtifacts
          // {
            pnameSuffix = "-integration";
            nativeBuildInputs = integration.backends ++ [ pkgs.jq ];
            doInstallCargoArtifacts = false;

            # `SAFIX_TEST_DISK_STAGING` on darwin, where no mount is memory-backed,
            # and `SAFIX_TEST_REQUIRE_SANDBOX` on linux, where a test skipped for
            # want of the generator envelope is a failure. Both are defined, with
            # their reasons, in ./checks/integration.nix.
            env = integration.suiteEnv;

            buildPhaseCargoCommand = ''
              cargoWithProfile test --locked --no-run --message-format json >artifacts.json
            '';

            doCheck = true;
            # Every JSON document the suite emits is kept, so
            # `checks.safix-json-schemas` can validate each against its schema.
            #
            # Every test skipped for want of the generator envelope appends its
            # name to `envelope-skips`. The count is printed whether the run
            # passed or not, and the file is kept in the output, which is where
            # the workflow reads which tests a runner did not run.
            checkPhaseCargoCommand = ''
              export HOME="$PWD"
              export SAFIX_JSON_CORPUS="$PWD/json-corpus"
              mkdir -p "$SAFIX_JSON_CORPUS"
              export SAFIX_TEST_SKIP_LOG="$PWD/envelope-skips"
              : > "$SAFIX_TEST_SKIP_LOG"
              status=0
              cargoWithProfile test --locked --no-fail-fast || status=$?
              echo "$(wc -l < "$SAFIX_TEST_SKIP_LOG" | tr -d ' ') test(s) skipped for want of the envelope"
              sed 's/^skipped for want of the envelope: /  /' "$SAFIX_TEST_SKIP_LOG"
              [ "$status" = 0 ] || exit "$status"
            '';

            # The test binaries carry a hash in their file name and the programs
            # they drive do not, so each is installed under the name cargo gave
            # the target. `.profile.test` is what separates the suite's own
            # binaries from the three programs it invokes.
            installPhaseCommand = ''
              install -d "$out/bin" "$out/libexec" "$out/share/safix"
              cp -r json-corpus "$out/share/safix/json-corpus"
              sort envelope-skips > "$out/share/safix/envelope-skips"

              jq -r 'select(.reason == "compiler-artifact" and .executable != null
                            and .profile.test == true
                            and (.target.kind | index("test")))
                     | "\(.target.name)\t\(.executable)"' artifacts.json \
                | while IFS=$'\t' read -r target executable; do
                    install -Dm555 "$executable" "$out/bin/$target"
                  done

              jq -r 'select(.reason == "compiler-artifact" and .executable != null
                            and .profile.test == false
                            and (.target.kind | index("bin")))
                     | "\(.target.name)\t\(.executable)"' artifacts.json \
                | while IFS=$'\t' read -r target executable; do
                    install -Dm555 "$executable" "$out/libexec/$target"
                  done

              for required in safix safix-nix-stub safix-test-shim safix-clan-stub safix-card-stub safix-age-plugin-stub safix-pass-stub safix-op-stub safix-lpass-stub safix-protonpass-stub safix-dcli-stub safix-bws-stub safix-passbolt-stub safix-keeper-stub safix-projection-dump safix-bao-stub safix-aws-stub safix-gcloud-stub safix-az-stub safix-scw-stub safix-doppler-stub safix-infisical-stub safix-curl-stub; do
                [ -x "$out/libexec/$required" ] \
                  || { echo "the suite did not build $required" >&2; exit 1; }
              done
              [ -n "$(ls -A "$out/bin")" ] \
                || { echo "the suite built no test binaries" >&2; exit 1; }
            '';
          }
        );

        # The same compiled suite, run whole against age 1.4.0 instead of the
        # pinned 1.3.2; ./checks/integration.nix says why both.
        safix-integration-age-1-4-0 =
          integration.runSuiteWithAge integration.age_1_4_0 config.checks.safix-integration
            "safix-integration-age-1-4-0";

        # The same compiled suite again, with every person the harness mints
        # holding a hybrid post-quantum identity, the kind `safix keygen`
        # mints by default, against each age.
        safix-integration-hybrid = integration.runSuiteWith {
          age = pkgs.age;
          identityKind = "hybrid";
        } config.checks.safix-integration "safix-integration-hybrid";

        safix-integration-hybrid-age-1-4-0 = integration.runSuiteWith {
          age = integration.age_1_4_0;
          identityKind = "hybrid";
        } config.checks.safix-integration "safix-integration-hybrid-age-1-4-0";

        safix-rs-clippy = craneLib.cargoClippy (
          withArtifacts
          // {
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          }
        );

        safix-rs-fmt = craneLib.cargoFmt (common // { cargoExtraArgs = "--all"; });

        safix-rs-deny = craneLib.cargoDeny common;

        safix-rs-audit = craneLib.cargoAudit (common // { inherit (inputs) advisory-db; });

        # The package installs a completion script for each of the four shells,
        # each the one `safix completions <shell>` prints, byte for byte.
        # Drill, observed: without `--nushell` in `postInstall` it fails with
        # "no nushell completion installed at …/safix.nu".
        safix-completions-installed =
          pkgs.runCommand "safix-completions-installed" { package = config.packages.safix; }
            ''
              check() {
                shell="$1" file="$package/$2"
                [ -f "$file" ] || { echo "no $shell completion installed at $file" >&2; exit 1; }
                "$package/bin/safix" completions "$shell" | cmp - "$file" \
                  || { echo "$file is not what safix completions $shell prints" >&2; exit 1; }
              }
              check bash share/bash-completion/completions/safix.bash
              check zsh share/zsh/site-functions/_safix
              check fish share/fish/vendor_completions.d/safix.fish
              check nushell share/nushell/vendor/autoload/safix.nu
              touch "$out"
            '';
      }
      // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-service-rotation-vm = pkgs.testers.runNixOSTest {
          name = "safix-service-rotation";
          nodes.machine = {
            virtualisation.memorySize = 2048;
            users.users.alice.isNormalUser = true;
            environment.systemPackages = [
              config.packages.safix
              pkgs.git
              pkgs.age
              pkgs.bubblewrap
              pkgs.openssl
            ];
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            print(machine.succeed("su - alice -c 'PATH=${pkgs.postgresql}/bin:${pkgs.mariadb}/bin:$PATH bash ${./checks/service-rotation.sh} /dev/shm' 2>&1"))
          '';
        };
        # Keep the database servers out of every other integration check.
        safix-service-rotation = craneLib.cargoTest (
          withArtifacts
          // {
            cargoTestExtraArgs = "--test service_rotation -- --include-ignored --test-threads=1";
            nativeBuildInputs = [
              (pkgs.python3.withPackages (p: [
                p.psycopg2
                p.pymysql
              ]))
              pkgs.postgresql
              pkgs.mariadb
              pkgs.openssl
            ]
            ++ integration.backends;
            env = integration.suiteEnv // {
              SAFIX_TEST_DATABASE_GUIDE = "${../../docs/guides/rotating-secrets.md}";
              SAFIX_TEST_ROTATION_GUIDE = "${
                ./checks/declaration-file/fixtures/guide-rotating-secrets/safix.toml
              }";
            };
            preCheck = ''
              export HOME="$PWD"
            '';
          }
        );

        # The search path the packaged command hands its children: the
        # operator's entries, then the packaged card plugin, last. The wrapper is
        # copied with its `exec` target replaced by `env`, so what is read is the
        # environment the wrapper itself built. Linux only, because the copy is
        # run in the build sandbox and the wrapper is the same text everywhere.
        #
        # Severity drill: deleting the `--suffix PATH` line turned this red on
        # the containment assertion, and moving the plugin into the `--prefix`
        # list turned it red on the ordering assertion.
        safix-wrapper-path =
          pkgs.runCommand "safix-wrapper-path"
            {
              wrapper = "${config.packages.safix}/bin/safix";
              plugin = "${pkgs.age-plugin-yubikey}/bin";
            }
            ''
              wrapped="$(grep -o '"[^"]*/bin/\.safix-wrapped"' "$wrapper" | tr -d '"')"
              [ -n "$wrapped" ] || { echo "the wrapper names no exec target" >&2; exit 1; }
              cp "$wrapper" ./safix
              chmod u+w ./safix
              # coreutils' `env` is a multi-call binary that dispatches on its
              # argv[0], so the copy must not rename it with `exec -a`.
              substituteInPlace ./safix \
                --replace-fail "$wrapped" ${pkgs.coreutils}/bin/env \
                --replace-fail 'exec -a "$0" ' 'exec '
              environment="$(${pkgs.coreutils}/bin/env -i PATH=/operator-bin ${pkgs.bash}/bin/bash ./safix)"
              path="$(printf '%s\n' "$environment" | sed -n 's/^PATH=//p')"
              echo "PATH=$path"

              case ":$path:" in
                *":$plugin:"*) ;;
                *) echo "the packaged plugin is not on PATH" >&2; exit 1 ;;
              esac
              case ":$path:" in
                *":/operator-bin:"*"$plugin:"*) ;;
                *) echo "the operator's PATH does not precede the packaged plugin" >&2; exit 1 ;;
              esac
              case "$path" in
                *":$plugin") ;;
                *) echo "the packaged plugin is not the last PATH entry" >&2; exit 1 ;;
              esac
              if printf '%s\n' "$environment" | grep -q '^SAFIX_AGE_PLUGIN_YUBIKEY='; then
                echo "the wrapper sets SAFIX_AGE_PLUGIN_YUBIKEY" >&2
                exit 1
              fi
              touch "$out"
            '';
      };
    };
}
