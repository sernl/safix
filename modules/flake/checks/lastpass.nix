# The lastpass target's checks.
#
# `safix-lastpass` runs `crates/safix/tests/lastpass_cli.rs`, which drives safix
# against `tests/support/lpass-stub.rs`: every mode, values only on standard
# input, the refusals, and that nothing is deleted.
#
# `safix-lastpass-mock` is what holds the stub to the real client. It builds
# `lpass-test` from the source nixpkgs packages `lastpass-cli` from: the same
# client compiled with `-DTEST_BUILD`, which links `test/http_mock.c` in place
# of its HTTP layer, so it needs no network and no account. It then runs
# `crates/safix/tests/lastpass_mock.rs` against it, which asserts the behaviours
# the stub claims: one trailing newline dropped, several matches exiting zero,
# `--field` refused on a site account, and the listing format. The service
# itself is never reached, and nothing here observes it.
#
# Linux only: the client's build on darwin was not observed.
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

      lpassMock = pkgs.lastpass-cli.overrideAttrs (_: {
        pname = "lastpass-cli-mock";
        buildFlags = [ "lpass-test" ];
        installPhase = ''
          runHook preInstall
          install -Dm755 lpass-test "$out/bin/lpass-test"
          runHook postInstall
        '';
        postInstall = "";
      });
    in
    lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
      checks.safix-lastpass = integration.runOne config.checks.safix-integration "safix-lastpass" "lastpass_cli" "";

      checks.safix-lastpass-mock =
        pkgs.runCommand "safix-lastpass-mock"
          {
            env = {
              SAFIX_TEST_LPASS_MOCK = "${lpassMock}/bin/lpass-test";
              SAFIX_TEST_REQUIRE_LPASS_MOCK = "1";
            };
            passthru = { inherit lpassMock; };
          }
          ''
            export HOME="$PWD"
            output="$(${config.checks.safix-integration}/bin/lastpass_mock --test-threads 1 2>&1)" || {
              printf '%s\n' "$output"
              exit 1
            }
            printf '%s\n' "$output"
            case "$output" in
              *"test result: ok. 0 passed"*) echo "no test ran" >&2; exit 1 ;;
              *"test result: ok."*) ;;
              *) echo "the suite reported no result" >&2; exit 1 ;;
            esac
            touch "$out"
          '';
    };
}
