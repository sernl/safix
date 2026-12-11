# `safix provider`, the secretspec endpoint, at three distances.
#
# `safix-secretspec-provider` runs the literal-frame suite in
# `crates/safix/tests/secretspec_provider.rs` out of the integration build:
# the endpoint driven over its pipes against a `safix.toml` repository with the
# real sops and age. Its severity drills are recorded at the head of that file.
#
# `safix-secretspec-conformance` runs secretspec's own IPC conformance runner,
# built from the release the pinned nixpkgs packages, against the shipped
# binary with a transport-only profile: the wire cases (framing, strict
# rejection, initialization state, notifications, lifecycle) that hold for any
# provider endpoint. The same check refuses a source input whose version is not
# the packaged secretspec's, so the runner and the client cannot drift apart.
# Drill, observed: `--override-input secretspec-src
# github:cachix/secretspec/v0.22.0` stops evaluation at that refusal.
# Drill, observed: answering an unadvertised `provider.` method with
# `method_not_found` instead of `capability_required` fails `wire.lifecycle`
# with "expected value-free capability_required response".
#
# `safix-secretspec-provider-vm` runs the packaged secretspec as a user of a
# NixOS machine with `safix.secretspecProvider.enable`, so discovery goes
# through the system claim, secretspec's own trust checks, and its own launch of
# the endpoint, none of which a build sandbox can stand up.
# Drills, observed: without `mode = "0444"` on the module's claim the claim is
# a symlink and the test fails at `test ! -L`; with the provider-roots check in
# the session skipped, the read from the repository not on the list
# "unexpectedly succeeded".
{
  config,
  inputs,
  lib,
  ...
}:
let
  flakeConfig = config;
in
{
  perSystem =
    {
      config,
      pkgs,
      self',
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };
      craneLib = inputs.crane.mkLib pkgs;
      source = inputs.secretspec-src;
      sourceVersion =
        (builtins.fromTOML (builtins.readFile "${source}/Cargo.toml")).workspace.package.version;

      # The runner reads its cases and schemas from beside its own manifest at
      # run time, through a path fixed when it compiles; pointed at the source
      # input instead, it finds them in the store.
      # The rewrite applies to the runner alone: crane's dependency build
      # replaces the workspace's sources with stubs, which hold no such path.
      conformanceArgs = {
        pname = "secretspec-ipc-conformance";
        version = sourceVersion;
        src = source;
        cargoExtraArgs = "--locked -p secretspec-ipc-conformance";
        doCheck = false;
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.yyjson ];
      };
      conformance = craneLib.buildPackage (
        conformanceArgs
        // {
          cargoArtifacts = craneLib.buildDepsOnly conformanceArgs;
          # The build script asks for yyjson before the C archive that needs it,
          # and `--as-needed` drops a shared library nothing has referenced yet;
          # naming it again last is what the archive's references resolve to.
          RUSTFLAGS = "-C link-arg=-lyyjson";
          postPatch = ''
            substituteInPlace conformance/ipc/runner/src/main.rs \
              --replace-fail 'Path::new(env!("CARGO_MANIFEST_DIR")).join("../cases")' \
                             'Path::new("${source}/conformance/ipc/cases").to_path_buf()' \
              --replace-fail 'Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/ipc/v1")' \
                             'Path::new("${source}/schema/ipc/v1").to_path_buf()'
          '';
        }
      );

      profile = pkgs.writeText "safix-transport-only-profile.json" (
        builtins.toJSON {
          schema_version = 1;
          kind = "transport_only";
          scheme = "safix";
          uri = "safix://alice";
          provider_name = "safix";
          expected_methods = [
            "provider.resolve_address"
            "provider.get"
            "provider.get_many"
            "provider.exists"
            "provider.reflect"
          ];
          arguments = [ "provider" ];
          environment = {
            HOME = "/homeless-shelter";
            PATH = lib.makeBinPath [ pkgs.coreutils ];
          };
        }
      );

      # A repository declaring in `safix.toml`, its policy written and two
      # values set by the safix under test, with the identity that opens them.
      vmFixture =
        pkgs.runCommand "safix-secretspec-vm-fixture"
          {
            nativeBuildInputs = [
              pkgs.age
              pkgs.git
              pkgs.sops
              self'.packages.safix
            ];
          }
          ''
            export HOME="$TMPDIR"
            mkdir -p "$out"
            age-keygen -o "$out/identity.txt" 2>/dev/null
            export SOPS_AGE_KEY_FILE="$out/identity.txt"
            recipient=$(age-keygen -y "$out/identity.txt")
            mkdir "$out/repo"
            cd "$out/repo"
            git init -q
            git config user.name fixture
            git config user.email fixture@example.invalid
            cat > safix.toml <<EOF
            [project]
            name = "demo"
            revision = "1.0"

            [users.alice]
            recipient = "$recipient"

            [profiles.default]
            API_TOKEN = { held_by = "alice", description = "the token" }
            DB_PASSWORD = { held_by = "alice" }
            EOF
            cat > secretspec.toml <<EOF
            [project]
            name = "demo"
            revision = "1.0"

            [providers]
            safix = "safix://alice"

            [profiles.default.defaults]
            providers = ["safix"]

            [profiles.default]
            API_TOKEN = { description = "found by convention" }
            DATABASE = { description = "found by reference", ref = { item = "db_password" } }
            NOT_DECLARED = { description = "declared in secretspec only", required = false }
            EOF
            git add -A
            git commit -q -m declare
            safix fix --yes
            git add -A
            git commit -q -m policy
            printf 'CANARY-vm-token' | safix set alice api_token
            printf 'CANARY-vm-password' | safix set alice db_password
            git add -A
            git commit -q --allow-empty -m values
          '';
    in
    {
      checks = {
        safix-secretspec-provider =
          integration.runOne config.checks.safix-integration "safix-secretspec-provider" "secretspec_provider"
            "";
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-secretspec-conformance =
          assert lib.assertMsg (sourceVersion == pkgs.secretspec.version)
            "inputs.secretspec-src is secretspec ${sourceVersion}, and the pinned nixpkgs packages ${pkgs.secretspec.version}; move the input's tag with nixpkgs.";
          pkgs.runCommand "safix-secretspec-conformance" { nativeBuildInputs = [ conformance ]; } ''
            secretspec-ipc-conformance run provider-endpoint \
              ${conformance}/bin/ipc-provider-conformance-driver \
              --implementation endpoint \
              --endpoint ${self'.packages.safix}/bin/safix \
              --profile ${profile}
            touch "$out"
          '';

        safix-secretspec-provider-vm = pkgs.testers.runNixOSTest {
          name = "safix-secretspec-provider-vm";
          nodes.machine = {
            imports = [ flakeConfig.flake.nixosModules.safix ];
            users.users.alice.isNormalUser = true;
            environment.systemPackages = [
              pkgs.git
              pkgs.secretspec
            ];
            safix.installer.package = self'.packages.safix;
            safix.secretspecProvider.enable = true;
          };
          testScript = ''
            import shlex

            machine.wait_for_unit("multi-user.target")
            for project in ["project", "other"]:
                machine.succeed(
                    f"cp -r ${vmFixture}/repo /home/alice/{project}"
                    f" && chown -R alice:users /home/alice/{project}"
                    f" && chmod -R u+w /home/alice/{project}"
                )
            machine.succeed("install -o alice -m 0400 ${vmFixture}/identity.txt /home/alice/identity.txt")

            def alice(command, project="project", succeed=True):
                script = (
                    f"cd /home/alice/{project}"
                    " && export SOPS_AGE_KEY_FILE=/home/alice/identity.txt SECRETSPEC_REASON=vm-check"
                    f" && {command}"
                )
                run = machine.succeed if succeed else machine.fail
                return run("su - alice -c " + shlex.quote(script))

            # The claim is a regular file, as secretspec requires.
            machine.succeed("test -f /etc/secretspec/providers.d/safix.secretspec.json")
            machine.succeed("test ! -L /etc/secretspec/providers.d/safix.secretspec.json")

            alice("safix provider allow /home/alice/project")
            digest = "git ls-files -z | xargs -0 sha256sum; git rev-parse HEAD"
            before = alice(digest)

            alice("secretspec check")
            assert alice("secretspec get API_TOKEN").strip() == "CANARY-vm-token"
            assert alice("secretspec get DATABASE").strip() == "CANARY-vm-password"
            assert "CANARY-vm-token" in alice("secretspec run -- printenv API_TOKEN")
            alice("secretspec get NOT_DECLARED", succeed=False)

            # Writes are refused and every tracked file is unchanged.
            alice("secretspec set API_TOKEN CANARY-vm-write", succeed=False)
            assert alice(digest) == before, "a refused write changed the repository"
            assert alice("git status --porcelain --untracked-files=no").strip() == ""

            # Every read reached the access log with the reason secretspec passed.
            log = alice("cat ~/.local/state/safix/access.jsonl")
            assert '"provider"' in log and "vm-check" in log, log
            assert "CANARY" not in log

            # The same manifest in a repository not on the list reads nothing.
            alice("secretspec get API_TOKEN", project="other", succeed=False)
          '';
        };
      };
    };
}
