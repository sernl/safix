# `safix provider`, the secretspec endpoint, at three distances.
#
# `safix-secretspec-provider` runs the literal-frame suite in
# `crates/safix/tests/secretspec_provider.rs` out of the integration build:
# the endpoint driven over its pipes against a `safix.toml` repository with the
# real sops and age. Its severity drills are recorded at the head of that file.
#
# `safix-secretspec-conformance` and `safix-secretspec-conformance-0-22-0` run
# secretspec's own IPC conformance runner, built from the source of each
# release in `secretspec-releases.nix`, against the shipped binary with a
# transport-only profile: the wire cases (framing, strict rejection,
# initialization state, notifications, lifecycle) that hold for any provider
# endpoint. The endpoint meets whichever secretspec a user has, so both the
# release the pinned nixpkgs packages and 0.22.0 are run. Each runner refuses a
# source whose version is not its CLI's, so the runner and the client cannot
# drift apart.
# Drill, observed: `--override-input secretspec-src
# github:cachix/secretspec/v0.22.0` stops evaluation at that refusal.
# Drill, observed: answering an unadvertised `provider.` method with
# `method_not_found` instead of `capability_required` fails `wire.lifecycle`
# with "expected value-free capability_required response".
#
# `safix-secretspec-provider-vm` runs secretspec 0.22.0 as a user of a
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
      releases = import ./secretspec-releases.nix { inherit pkgs inputs; };
      craneLib = inputs.crane.mkLib pkgs;
      versionOf =
        source: (builtins.fromTOML (builtins.readFile "${source}/Cargo.toml")).workspace.package.version;

      # The runner reads its cases and schemas from beside its own manifest at
      # run time, through a path fixed when it compiles; pointed at the source
      # input instead, it finds them in the store.
      # The rewrite applies to the runner alone: crane's dependency build
      # replaces the workspace's sources with stubs, which hold no such path.
      conformanceOf =
        { source, cli }:
        let
          version = versionOf source;
          args = {
            pname = "secretspec-ipc-conformance";
            inherit version;
            src = source;
            cargoExtraArgs = "--locked -p secretspec-ipc-conformance";
            doCheck = false;
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ pkgs.yyjson ];
          };
        in
        assert lib.assertMsg (version == cli.version)
          "the secretspec source is ${version}, and the CLI beside it is ${cli.version}; move both together.";
        craneLib.buildPackage (
          args
          // {
            cargoArtifacts = craneLib.buildDepsOnly args;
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

      conformanceCheck =
        name: release:
        let
          conformance = conformanceOf release;
        in
        pkgs.runCommand name { nativeBuildInputs = [ conformance ]; } ''
          secretspec-ipc-conformance run provider-endpoint \
            ${conformance}/bin/ipc-provider-conformance-driver \
            --implementation endpoint \
            --endpoint ${self'.packages.safix}/bin/safix \
            --profile ${profile}
          touch "$out"
        '';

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
      # values set by the safix under test, with the identity that opens them;
      # and beside it `wide`, a project of realistic size: thirty entries alice
      # reaches in three documents, her own and two she carries with bob and
      # with carol.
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
            age-keygen -pq=false -o "$out/identity.txt" 2>/dev/null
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

            mkdir "$out/wide"
            cd "$out/wide"
            git init -q
            git config user.name fixture
            git config user.email fixture@example.invalid
            other=$(age-keygen -pq=false 2>/dev/null | age-keygen -y)
            third=$(age-keygen -pq=false 2>/dev/null | age-keygen -y)
            {
              printf '[project]\nname = "demo"\nrevision = "1.0"\n\n'
              printf '[users.alice]\nrecipient = "%s"\n\n' "$recipient"
              printf '[users.bob]\nrecipient = "%s"\n\n' "$other"
              printf '[users.carol]\nrecipient = "%s"\n\n' "$third"
              printf '[profiles.default]\n'
              for i in $(seq -w 1 10); do
                printf 'OWN_%s = { held_by = "alice" }\n' "$i"
                printf 'TEAM_%s = { carried_by = ["alice", "bob"], shared = true }\n' "$i"
                printf 'OPS_%s = { carried_by = ["alice", "carol"], shared = true }\n' "$i"
              done
            } > safix.toml
            {
              printf '[project]\nname = "demo"\nrevision = "1.0"\n\n'
              printf '[providers]\nsafix = "safix://alice"\n\n'
              printf '[profiles.default.defaults]\nproviders = ["safix"]\n\n'
              printf '[profiles.default]\n'
              for i in $(seq -w 1 10); do
                for key in OWN TEAM OPS; do
                  printf '%s_%s = { description = "wide" }\n' "$key" "$i"
                done
              done
            } > secretspec.toml
            git add -A
            git commit -q -m declare
            safix fix --yes
            git add -A
            git commit -q -m policy
            for i in $(seq -w 1 10); do
              for entry in own team ops; do
                printf 'CANARY-wide-%s-%s' "$entry" "$i" | safix set alice "''${entry}_$i"
              done
            done
            git add -A
            git commit -q --allow-empty -m values
          '';

      # Drives `safix provider` as secretspec does, one session at a time, and
      # times beside each session the floor its read cannot go below: the two
      # `git rev-parse` the endpoint runs and, per document, one flushed line
      # beside the access log and one `sops decrypt`. The two are interleaved
      # so a busy host slows both sides alike. Prints one JSON object per
      # session; exits non-zero only when the endpoint does not answer as
      # expected. With `SAFIX_PROVIDER_TRACE` naming a file, the endpoint runs
      # under strace and every flush it makes is written there.
      providerTiming = pkgs.writeText "safix-provider-timing.py" ''
        import json
        import os
        import pathlib
        import subprocess
        import sys
        import time

        sops, repository, sessions = sys.argv[1], sys.argv[2], int(sys.argv[3])
        keys = sys.argv[4:]
        trace = os.environ.get("SAFIX_PROVIDER_TRACE")
        endpoint = ["safix", "provider"]
        if trace:
            endpoint = ["strace", "-f", "-qq", "-e", "trace=fdatasync,fsync", "-o", trace] + endpoint
        documents = sorted(
            str(path) for path in pathlib.Path(repository, "secrets").rglob("*.yaml")
        )


        def since(started):
            return round((time.monotonic() - started) * 1000, 1)


        def session():
            started = time.monotonic()
            child = subprocess.Popen(
                endpoint, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd="/"
            )
            identifier = 0

            def call(method, params):
                nonlocal identifier
                identifier += 1
                frame = {
                    "jsonrpc": "2.0",
                    "id": identifier,
                    "method": method,
                    "_meta": {"deadline_unix_ms": int(time.time() * 1000) + 30_000},
                    "params": params,
                }
                child.stdin.write((json.dumps(frame) + "\n").encode())
                child.stdin.flush()
                response = json.loads(child.stdout.readline())
                if "result" not in response:
                    sys.exit(f"{method} was refused: {response}")
                return response["result"]

            call(
                "rpc.initialize",
                {
                    "protocol": "secretspec.provider",
                    "versions": [1],
                    "client": {"name": "timing", "version": "1"},
                    "limits": {"max_frame_bytes": 1048576, "max_in_flight": 16},
                    "client_methods": [],
                    "application": {
                        "scheme": "safix",
                        "uri": "safix://alice",
                        "context": {
                            "project": "demo",
                            "profile": "default",
                            "base_dir": repository,
                            "reason": "timing",
                            "requested_authorization_duration_ms": None,
                        },
                    },
                },
            )
            initialized = since(started)
            asked = time.monotonic()
            batch = call(
                "provider.get_many",
                {
                    "requests": [
                        {
                            "name": key,
                            "address": {
                                "kind": "convention",
                                "project": "demo",
                                "profile": "default",
                                "key": key,
                            },
                        }
                        for key in keys
                    ]
                },
            )
            answered = since(asked)
            found = sum(1 for result in batch["results"] if result["status"] == "found")
            child.stdin.close()
            if child.wait() != 0:
                sys.exit("the endpoint exited non-zero")
            if found != len(keys):
                sys.exit(f"{found} of {len(keys)} keys were found")
            return initialized, answered


        def floor():
            started = time.monotonic()
            for _ in range(2):
                subprocess.run(
                    ["git", "rev-parse", "--show-toplevel"],
                    cwd=repository,
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            scratch = pathlib.Path.home() / ".local/state/safix/timing-floor"
            for document in documents:
                with open(scratch, "a") as flushed:
                    flushed.write("{}\n")
                    flushed.flush()
                    os.fdatasync(flushed.fileno())
                subprocess.run(
                    [sops, "decrypt", "--output-type", "json", document],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            return since(started)


        for _ in range(sessions):
            initialized, answered = session()
            print(
                json.dumps(
                    {
                        "keys": len(keys),
                        "documents": len(documents),
                        "initialize_ms": initialized,
                        "get_many_ms": answered,
                        "floor_ms": floor(),
                    }
                ),
                flush=True,
            )
      '';
    in
    {
      checks = {
        safix-secretspec-provider =
          integration.runOne config.checks.safix-integration "safix-secretspec-provider" "secretspec_provider"
            "";
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-secretspec-conformance = conformanceCheck "safix-secretspec-conformance" releases."0.21.1";
        safix-secretspec-conformance-0-22-0 =
          conformanceCheck "safix-secretspec-conformance-0-22-0"
            releases."0.22.0";

        safix-secretspec-provider-vm = pkgs.testers.runNixOSTest {
          name = "safix-secretspec-provider-vm";
          nodes.machine = {
            imports = [ flakeConfig.flake.nixosModules.safix ];
            users.users.alice.isNormalUser = true;
            environment.systemPackages = [
              pkgs.git
              pkgs.python3
              releases."0.22.0".cli
              pkgs.strace
            ];
            # The guest's root lives in its memory, so a flush inside it does
            # not wait on the builder's disk. On a builder busy with other
            # builds one flush by `safix provider allow` was seen to take 45
            # seconds, which no read that records before it decrypts can
            # absorb under secretspec's 30-second deadline. What the flushes
            # cost is held below by counting them, which no host can slow.
            virtualisation.diskImage = null;
            safix.installer.package = self'.packages.safix;
            safix.secretspecProvider.enable = true;
          };
          testScript = ''
            import hashlib
            import json
            import shlex
            import statistics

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
            # From 0.22 secretspec masks a value's exact bytes in its child's
            # output, so what reached the child is compared by digest.
            delivered = alice("secretspec run -- sh -c 'printf %s \"$API_TOKEN\" | sha256sum'")
            assert delivered.split()[0] == hashlib.sha256(b"CANARY-vm-token").hexdigest(), delivered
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

            # A project of realistic size: thirty entries in three documents,
            # read through secretspec itself, then the endpoint alone on the
            # batch `secretspec check` sends. secretspec gives that operation
            # 30 seconds. The endpoint flushes its access records
            # once per document, which strace counts whatever the host's load;
            # and its time stays within twice the floor measured beside it, so
            # a decryption per entry or an evaluation per request fails here
            # long before it would meet the deadline, on an idle host or a
            # busy one.
            machine.succeed(
                "cp -r ${vmFixture}/wide /home/alice/wide"
                " && chown -R alice:users /home/alice/wide && chmod -R u+w /home/alice/wide"
            )
            alice("safix provider allow /home/alice/wide")
            alice("secretspec check", project="wide")
            assert alice("secretspec get OPS_10", project="wide").strip() == "CANARY-wide-ops-10"
            wide = " ".join(f"{key}_{i:02d}" for i in range(1, 11) for key in ["OWN", "TEAM", "OPS"])
            timing = "python3 ${providerTiming} ${pkgs.sops}/bin/sops /home/alice/wide"
            alice(f"SAFIX_PROVIDER_TRACE=/tmp/provider-flushes {timing} 1 {wide}")
            flushes = alice("grep -c sync /tmp/provider-flushes").strip()
            sessions = [json.loads(line) for line in alice(f"{timing} 7 {wide}").splitlines()]
            answered = statistics.median(session["get_many_ms"] for session in sessions)
            floor = statistics.median(session["floor_ms"] for session in sessions)
            print(
                f"provider.get_many of 30 entries in 3 documents: {flushes} flushes,"
                f" median {answered} ms, floor {floor} ms"
            )
            assert flushes == "3", f"one batch over three documents flushed {flushes} times"
            assert answered <= 2 * floor, f"the endpoint took more than twice its floor: {sessions}"
          '';
        };
      };
    };
}
