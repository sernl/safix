# The integration suite, and how one test of it becomes one check.
#
# `crates/safix/tests/` drives the built binary against throwaway repositories
# with real backends. The suite is compiled once — by `checks.safix-integration`
# in `modules/flake/rust.nix`, which also runs it whole — and every other check
# that names a mode runs one test out of that build. Compiling it once per named
# check would be the same evidence at twenty-two times the cost.
#
# The programs a test drives are named in the environment rather than found
# on a path, because `CARGO_BIN_EXE_*` is fixed when the test compiles and points
# inside the build directory of whatever compiled it. `crates/safix/tests/harness`
# reads these and falls back to the compiled-in path, so `cargo test` in a
# devshell needs none of them.
{ pkgs }:
let
  # The age the product is pinned to everywhere else is nixpkgs' 1.3.2, and it
  # stays the floor every other check runs. 1.4.0 is the version a package
  # manager hands a user first, and its bare `age-keygen` mints a hybrid
  # post-quantum identity where 1.3.2 mints a classic one, so the suite runs
  # against it too, in `checks.safix-integration-age-1-4-0`. The source is the
  # upstream `v1.4.0` tag.
  age_1_4_0 = pkgs.age.overrideAttrs (
    finalAttrs: _: {
      version = "1.4.0";
      src = pkgs.fetchFromGitHub {
        owner = "FiloSottile";
        repo = "age";
        tag = "v${finalAttrs.version}";
        hash = "sha256-nigbTdhVWlG9Hc6zuMg2Fdxub3AxMul9YIlV1yGhKtA=";
      };
      vendorHash = "sha256-cNh9U7OjoxewskX/+Ezln+U7p44g2h+Zx1dVKAaK6Ww=";
      # age's own tests are age's evidence, and nixpkgs' builders run them for
      # every age it ships. Here they failed twice on a loaded builder without
      # finding anything: `TestScript/pqc` on age's five-second "waiting on
      # plugin" notice, and `internal/stream`'s round trips on go's ten-minute
      # test limit. The version check still runs.
      doCheck = false;
    }
  );

  # Every backend the suite drives for real. Only `nix` is stubbed, and by a
  # binary the suite builds itself: standing a stub in for sops is what would let
  # a check stay green over a command calling something the tree no longer
  # contains.
  #
  # coreutils carries `timeout` and `kill`, which open and close the windows the
  # abort residue check drills, and `id`, which names the staging directory. The
  # syscall proof's observer is `strace`, which needs ptrace and is therefore
  # linux only — the check that uses it says so itself on other platforms.
  backendsWith =
    age:
    [
      age
      pkgs.coreutils
      # The loopback token service tests use the real HTTP client in confinement.
      pkgs.curl
      pkgs.git
      pkgs.gnupg
      # The envelope every generator fragment runs inside. The runtime resolves it
      # out of nixpkgs at spawn time the way it resolves `runtimeInputs`, and the
      # stubbed `nix` asserts that resolution's shape rather than performing it, so
      # a suite driving a generator needs the backend on `PATH` for the stub to
      # find. bubblewrap is linux-only in nixpkgs; darwin's backend is the system's
      # `/usr/bin/sandbox-exec` and is acquired from nowhere.
      # For `nix-instantiate` alone: `--parse` holds the declaration `adduser`
      # generates to being nix, and `--eval` over the dummy store holds the group
      # expression `migrate` writes for agenix to its value. Neither needs a store
      # or a daemon, so both are available where a flake evaluation is not; the
      # `nix` the runtime evaluates with stays the stub, which it reaches through
      # `SAFIX_NIX` rather than by name on a path.
      pkgs.nix
      pkgs.sops
      # `safix upload`'s local archive step alone: the ssh-adjacent tools that
      # verb shells out to are stubbed through `SAFIX_SSH_KEYGEN`/
      # `SAFIX_SSH_TO_AGE`/`SAFIX_SSH_KEYSCAN`/`SAFIX_SSH` and never reach a real
      # binary named on `PATH`, so `tar` is the one real tool that verb needs here.
      pkgs.gnutar
      # A fixture's own `ssh-keygen`, not the runtime's. `install.rs` mints a real
      # RSA host identity to encrypt to, because what it asserts is that safix
      # reads an SSH private key natively — and a stub cannot mint a key another
      # tool's cryptography has to accept. The runtime's own ssh lookups stay
      # stubbed; nothing here puts a real one on the path for them.
      pkgs.openssh
      # A fixture's own as well: `install.rs` encrypts to the age recipient of
      # an ed25519 host key it minted.
      pkgs.ssh-to-age
    ]
    ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      pkgs.bubblewrap
      pkgs.strace
      # `setsid`, for the runs that lead a session with no controlling terminal
      # and for a developer's terminal that would otherwise answer a prompt; see
      # `session_of_its_own` and `detached` in `crates/safix/tests/harness`.
      # linux-only in this list because darwin ships no `setsid`, and the tests
      # that need it are linux-only for that reason. A picker's controlling
      # terminal comes from the runtime's own session leader and needs none.
      pkgs.util-linux
      # A real age plugin, driven against its own software TPM
      # (`_AGE_TPM_SIMULATOR=1`), for `safix enroll --plugin tpm` and the
      # plugin recipient paths of `adduser` and the writes. linux-only, as
      # nixpkgs packages it.
      pkgs.age-plugin-tpm
    ];

  backends = backendsWith pkgs.age;

  # The suite stages plaintext, and it verifies its scratch directory is
  # memory-backed before it will. On darwin nothing is: `memory_backed` reads
  # `statfs` for linux's tmpfs and ramfs magic numbers and deliberately declines to
  # guess at anything else, because a RAM disk `hdiutil` attaches carries an
  # ordinary apfs filesystem and is indistinguishable from a disk from there. So
  # the platform's answer to "stage this plaintext" is a refusal naming
  # `--allow-disk-staging`, and that refusal is the contract.
  #
  # This is that contract's other half rather than a way around it. The runtime
  # documents an acknowledgement, the harness documents `SAFIX_TEST_DISK_STAGING`
  # for the same fact, and giving it is what lets the suite run at all on the
  # platform — which is what tests the other several hundred claims safix makes
  # there. Withholding it would not test the refusal; it would only stop darwin
  # being tested, and the refusal is asserted in its own right and red-capably by
  # `staging::tests::establishment_answers_the_mounts_it_found`.
  #
  # What it does not touch is the tmpfs guarantee itself. That claim is
  # `safix-memory-backing`, which is present on linux where both directions of the
  # comparison exist and absent on darwin rather than half-made — see
  # ./single-runtime.nix.
  stagingEnv = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
    SAFIX_TEST_DISK_STAGING = "1";
  };

  # A test that runs a generator fragment asks the runtime's own probe whether
  # the envelope can be applied, and where it cannot it is skipped with a line
  # beginning "skipped for want of the envelope:" rather than failing — see
  # `envelope_or_skip` in `crates/safix/tests/harness`. `SAFIX_TEST_REQUIRE_SANDBOX`
  # turns that skip into a failure, and it is set wherever this file can know
  # the envelope applies.
  #
  # That is linux, and linux alone. Every linux builder this flake is checked on
  # runs bubblewrap nested in the build sandbox — the workflow lifts Ubuntu's
  # user-namespace restriction for exactly that — so a skip there is a defect and
  # fails. On darwin the answer belongs to the machine and not to the platform:
  # a Mac applies a `sandbox-exec` profile and a rented macOS runner refuses to,
  # and nothing an evaluation can read tells the two apart. So darwin builds
  # without the requirement, a Mac runs every test anyway because its probe says
  # yes, and a runner's skips are counted and named by the suite and by the
  # workflow rather than passing for coverage.
  requireEnvelopeEnv = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
    SAFIX_TEST_REQUIRE_SANDBOX = "1";
  };

  # Everything the suite's own environment adds, for the whole-suite run and for
  # every check that runs one test of it.
  suiteEnv =
    stagingEnv
    // requireEnvelopeEnv
    // {
      # The generated declarations `migrate_plan` compares against, which the
      # Rust source leaves out with the rest of the nix modules.
      SAFIX_TEST_MIGRATE_PLAN = "${./migrate-plan}";
    };

  # The programs a test drives, out of the compiled suite.
  programsOf = suite: {
    SAFIX_TEST_BINARY = "${suite}/libexec/safix";
    # The directory every registered store target's stand-in is in, by name.
    SAFIX_TEST_STORE_STUBS = "${suite}/libexec";
    SAFIX_TEST_SECRET_TOOL_STUB = "${suite}/libexec/safix-secret-tool-stub";
    SAFIX_TEST_NIX_STUB = "${suite}/libexec/safix-nix-stub";
    SAFIX_TEST_SHIM = "${suite}/libexec/safix-test-shim";
    SAFIX_TEST_CLAN_STUB = "${suite}/libexec/safix-clan-stub";
    SAFIX_TEST_CARD_STUB = "${suite}/libexec/safix-card-stub";
    SAFIX_TEST_AGE_PLUGIN_STUB = "${suite}/libexec/safix-age-plugin-stub";
    SAFIX_TEST_TRANSPORT_STUB = "${suite}/libexec/safix-transport-stub";
    SAFIX_TEST_GIT_SHIM = "${suite}/libexec/safix-git-shim";
    # The one stubbed target that also has a real-binary check beside it:
    # `checks.safix-pass-cli` drives the real `pass` over a store it
    # mints, because this tool is free-licensed and needs neither a
    # network nor an account. So this stub answers "what vectors did
    # safix send" and that check answers "do they mean what safix thinks".
    SAFIX_TEST_PASS_STUB = "${suite}/libexec/safix-pass-stub";
    # The vault's client, whose absence from `backends` is recorded rather
    # than incidental: `bw` cannot authenticate without a network and a
    # `nix build` has none, so no check of this repository runs a real
    # one. `../checks/bitwarden.nix`'s header states that absence and
    # names the measurement that would unblock a VM check.
    SAFIX_TEST_BW_STUB = "${suite}/libexec/safix-bw-stub";
    # This target contributes nothing to `backends` and never will: the
    # real program is unfree, there is no self-hostable server, and every
    # authentication path needs the network, so the stand-in is the only
    # `op` any check of this repository runs.
    SAFIX_TEST_OP_STUB = "${suite}/libexec/safix-op-stub";
    # The LastPass client's stand-in. `checks.safix-lastpass-mock` holds its
    # answers to the real `lpass`, built against the mock server its own
    # test suite links, which needs no network and no account.
    SAFIX_TEST_LPASS_STUB = "${suite}/libexec/safix-lpass-stub";
    # The Proton Pass client's stand-in, the only `pass-cli` a check runs:
    # every command past `--help` needs a Proton account and the network.
    SAFIX_TEST_PROTON_PASS_STUB = "${suite}/libexec/safix-protonpass-stub";
    # The Dashlane client's stand-in, the only `dcli` a check runs.
    SAFIX_TEST_DCLI_STUB = "${suite}/libexec/safix-dcli-stub";
    # The Bitwarden Secrets Manager client's stand-in, the only `bws` a check
    # runs: nixpkgs marks the package unfree.
    SAFIX_TEST_BWS_STUB = "${suite}/libexec/safix-bws-stub";
    # The Passbolt client's stand-in. `checks.safix-passbolt-client` runs the
    # real `passbolt` against a server the test answers for.
    SAFIX_TEST_PASSBOLT_STUB = "${suite}/libexec/safix-passbolt-stub";
    # The Keeper client's stand-in, the only `keeper` a check runs: nixpkgs
    # does not package Keeper Commander.
    SAFIX_TEST_KEEPER_STUB = "${suite}/libexec/safix-keeper-stub";
    # OpenBao's and HashiCorp Vault's client. `checks.safix-openbao-cli`
    # holds it to the real `bao`; `vault` is unfree and no check runs it.
    SAFIX_TEST_BAO_STUB = "${suite}/libexec/safix-bao-stub";
    # The AWS CLI, held to the real one against moto by `checks.safix-aws-cli`.
    SAFIX_TEST_AWS_STUB = "${suite}/libexec/safix-aws-stub";
    # The Google Cloud, Azure and Scaleway CLIs. None of the three services
    # runs offline, so these stubs are the only ones any check runs.
    SAFIX_TEST_GCLOUD_STUB = "${suite}/libexec/safix-gcloud-stub";
    SAFIX_TEST_AZ_STUB = "${suite}/libexec/safix-az-stub";
    SAFIX_TEST_SCW_STUB = "${suite}/libexec/safix-scw-stub";
    # Doppler's and Infisical's clients. Both services need the network and an
    # account, so the stand-ins are the only ones any check runs.
    SAFIX_TEST_DOPPLER_STUB = "${suite}/libexec/safix-doppler-stub";
    SAFIX_TEST_INFISICAL_STUB = "${suite}/libexec/safix-infisical-stub";
    # Fly.io's, Cloudflare's, Vercel's, GitLab's and Heroku's APIs behind a
    # modelled curl.
    # `secret_store::create_only`'s own tests hold the configuration safix
    # writes to the real curl; no check reaches any service.
    SAFIX_TEST_CURL_STUB = "${suite}/libexec/safix-curl-stub";
  };

  # One check that runs one test of the compiled suite, with something on `PATH`
  # that the rest of the suite has no reason to carry.
  #
  # An empty `filter` runs every test in the target, which is what the
  # single-runtime checks want: each of those is one claim made of several
  # windows or several channels, and splitting it across attributes would leave a
  # check asserting a fragment of a claim.
  #
  # A filter naming nothing is the failure this guards against: libtest exits
  # zero having run no test, so a renamed test would turn a check green by
  # silently ceasing to assert anything. The result line is read for that.
  #
  # `extra` exists for one check, which needs the real `keepassxc-cli` and whose
  # closure is a Qt application. Putting it in `backends` would make every check
  # on this page carry it for the sake of one, and leaving it out entirely would
  # make that check state an absence and pass — which is how a claim stops being
  # made without anybody deciding to stop making it.
  runOneWith =
    extra: suite: name: target: selection:
    let
      byPrefix = builtins.isAttrs selection;
      filter = if byPrefix then selection.prefix else selection;
    in
    pkgs.runCommand name
      {
        nativeBuildInputs = backends ++ extra;
        env = programsOf suite // suiteEnv;
        SAFIX_TEST_STORE_MATRIX = builtins.elem target [
          "store_cli"
          "pass_cli"
          "pass_tree_cli"
          "secret_service_cli"
          "openbao_cli"
          "sops_file"
          "age_dotenv"
          "ejson_cli"
        ];
        # Which test the check runs, for a caller that has to know without
        # reading the script: the workflow uses it to find the checks whose one
        # test a runner without the envelope would skip.
        passthru.suiteTest = { inherit target filter; };
      }
      ''
        export HOME="$PWD"

        ${
          if target == "secret_service_cli" then
            ''
              # Do not let a provider prompt hide the current step behind captured output.
              binary=${suite}/bin/${target}
              "$binary" --list --format terse | cut -d: -f1 | while read -r test; do
                echo "starting $test"
                command=("$binary" "$test" --exact --nocapture --test-threads 1)
                if [ "$test" = an_unanswered_prompt_and_a_silent_service_are_bounded ]; then
                  command=(xvfb-run -a env SAFIX_TEST_PRIVATE_DISPLAY=1 "''${command[@]}")
                fi
                timeout -k 5s 180s "''${command[@]}" 2>&1 || exit $?
              done | tee results
              output=$(<results)
              status=0
            ''
          else
            ''
              set +e
              output="$(${suite}/bin/${target} ${
                if filter == "" || byPrefix then filter else "${filter} --exact"
              } --nocapture --test-threads 1 2>&1)"
              status=$?
              set -e
              printf '%s\n' "$output"
            ''
        }
        if [ "$status" != 0 ]; then
          echo "the suite refused ${target} ${filter}" >&2
          exit "$status"
        fi

        case "$output" in
          *"test result: ok. 0 passed"*)
            echo "no test ran: ${target} has no test named '${filter}'" >&2
            exit 1
            ;;
          *"test result: ok."*) ;;
          *)
            echo "the suite reported no result for ${target} ${filter}" >&2
            exit 1
            ;;
        esac
        ${pkgs.lib.optionalString byPrefix ''
          passed="$(printf '%s\n' "$output" | grep -c '^test ${filter}.* \.\.\. ok$' || true)"
          if [ "$passed" -lt ${toString selection.minimum} ]; then
            echo "expected at least ${toString selection.minimum} ${target} tests starting with ${filter}, got $passed" >&2
            exit 1
          fi
        ''}

        skipped="$(printf '%s\n' "$output" | grep -c 'skipped for want of the envelope:' || true)"
        echo "${target} ${filter}: $skipped test(s) skipped for want of the envelope"

        if [ -n "$SAFIX_TEST_STORE_MATRIX" ]; then
          printf '%s\n' "$output" | grep '^STORE' > "$out"
        fi
        touch "$out"
      '';

  # Every test of the compiled suite again, with another age on `PATH` in place
  # of the pinned one, so a second age costs one run and no second compile. The
  # runtime finds age and age-keygen on `PATH` when `SAFIX_AGE` and
  # `SAFIX_AGE_KEYGEN` are unset, and the fixtures call them by name, so
  # both reach the age named here; the version is read back before any test
  # runs, so a `PATH` that found another age would fail rather than retest the
  # pin. `cargo test` runs each test target from its package directory, and
  # the one target that reads the source tree, the dotenv corpus, is given it
  # through its own variable.
  #
  # `identityKind` is the kind of identity the harness mints for every person,
  # through the harness-only `SAFIX_TEST_IDENTITY_KIND`: `hybrid` reruns the
  # same compiled suite with every fixture identity post-quantum, which is the
  # evidence that every path works for the identity `safix keygen` mints by
  # default.
  runSuiteWith =
    { age, identityKind }:
    suite: name:
    pkgs.runCommand name
      {
        # One test runs the `cargo` that built the suite, with safix as its
        # credential provider. `cargo test` names itself in `CARGO` for the tests
        # it runs; this run has no `cargo test` around it.
        nativeBuildInputs = backendsWith age ++ [ pkgs.cargo ];
        env =
          programsOf suite
          // suiteEnv
          // {
            SAFIX_DOTENV_CORPUS = "${../../../crates/safix-core/tests/corpus/dotenv}";
            SAFIX_TEST_IDENTITY_KIND = identityKind;
          };
      }
      ''
        export HOME="$PWD"

        for program in age age-keygen; do
          found="$("$program" --version)"
          [ "$found" = "v${age.version}" ] \
            || { echo "$program on PATH is $found, not v${age.version}" >&2; exit 1; }
        done

        export SAFIX_TEST_SKIP_LOG="$PWD/envelope-skips"
        : > "$SAFIX_TEST_SKIP_LOG"
        failed=()
        for target in ${suite}/bin/*; do
          "$target" || failed+=("$(basename "$target")")
        done
        echo "$(wc -l < "$SAFIX_TEST_SKIP_LOG" | tr -d ' ') test(s) skipped for want of the envelope"
        sed 's/^skipped for want of the envelope: /  /' "$SAFIX_TEST_SKIP_LOG"

        if [ "''${#failed[@]}" != 0 ]; then
          echo "against age ${age.version} with ${identityKind} identities, these targets failed: ''${failed[*]}" >&2
          exit 1
        fi
        touch "$out"
      '';
  runSuiteWithAge =
    age:
    runSuiteWith {
      inherit age;
      identityKind = "classic";
    };
in
{
  inherit
    age_1_4_0
    backends
    runOneWith
    runSuiteWith
    runSuiteWithAge
    suiteEnv
    ;
  inherit (pkgs) keepassxc;

  # The ordinary form, with nothing beyond the backends every check carries.
  runOne = runOneWith [ ];
}
