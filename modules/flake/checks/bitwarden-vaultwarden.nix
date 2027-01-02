# Drives the real `bw` client against a local Vaultwarden server through
# `safix sync bitwarden`, which `crates/safix/tests/support/bw-stub.rs` cannot:
# the stub answers the contract safix believes the client keeps, and this check
# asks the client itself. It holds, against the pinned `bitwarden-cli` and
# `vaultwarden`:
#
#   - that `bw status` reports the configured server as safix's preflight
#     compares it, and `locked` and `unlocked` as safix reads them;
#   - that `bw unlock --passwordfile /dev/stdin` with the master password on a
#     pipe returns a session key the later invocations accept, and that the
#     `bw lock` safix issues after a run it unlocked takes effect;
#   - that the base64 JSON safix writes on standard input to `bw create item`
#     and `bw edit item` is accepted, and that a value and the username, url and
#     notes fields reach the server, read back through a session of the test's
#     own after a `bw sync`;
#   - that an item the client created is found by `bw list items --search` and
#     its password pulled into safix;
#   - that a change made in the vault is taken by a two-way mapping, and that a
#     converged run leaves the item's `revisionDate` alone and creates nothing.
#
# The account is registered by ./bitwarden-vaultwarden/register.py, because
# `bw` has no register command. The client refuses a server that is not https,
# so the server holds a certificate from an authority made for the check, which
# the client is told of with NODE_EXTRA_CA_CERTS. Nothing reaches a network
# beyond the two VMs.
{ lib, ... }:
{
  perSystem =
    { pkgs, self', ... }:
    let
      drivers = import ./bitwarden-vaultwarden/suite.nix {
        inherit pkgs;
        integration = self'.checks.safix-integration;
      };
      register = pkgs.writers.writePython3Bin "register" {
        libraries = [ pkgs.python3Packages.cryptography ];
        flakeIgnore = [ "E501" ];
      } (builtins.readFile ./bitwarden-vaultwarden/register.py);
      tls = pkgs.runCommand "safix-vaultwarden-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
        mkdir -p $out
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 36500 \
          -subj "/CN=safix vaultwarden check" -keyout ca-key.pem -out $out/ca.pem \
          -addext "keyUsage=critical,keyCertSign,cRLSign"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 36500 \
          -CA $out/ca.pem -CAkey ca-key.pem -subj "/CN=server" \
          -keyout $out/key.pem -out $out/cert.pem \
          -addext "basicConstraints=critical,CA:FALSE" -addext "subjectAltName=DNS:server,DNS:localhost"
        chmod 0444 $out/key.pem
      '';
      walk = pkgs.writeShellApplication {
        name = "safix-vaultwarden-walk";
        runtimeInputs = [
          register
          pkgs.bitwarden-cli
          pkgs.jq
          pkgs.git
          pkgs.age
          pkgs.sops
          pkgs.util-linux
          self'.packages.safix
        ];
        text = ''
          # shellcheck source=/dev/null
          source ${drivers}/setup
        ''
        + builtins.readFile ./bitwarden-vaultwarden/walk.sh;
      };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-bitwarden-vaultwarden = pkgs.testers.runNixOSTest {
          name = "safix-bitwarden-vaultwarden";
          nodes.server = {
            services.vaultwarden = {
              enable = true;
              config = {
                ROCKET_ADDRESS = "0.0.0.0";
                ROCKET_PORT = 8000;
                DOMAIN = "https://server:8000";
                ROCKET_TLS = ''{certs="${tls}/cert.pem",key="${tls}/key.pem"}'';
                SIGNUPS_ALLOWED = true;
              };
            };
            networking.firewall.allowedTCPPorts = [ 8000 ];
          };
          nodes.client = {
            virtualisation.memorySize = 2048;
            users.users.alice.isNormalUser = true;
            environment.systemPackages = [ walk ];
          };
          # Every bound here is for a builder sharing its cores with other work:
          # the driver's own five minutes for a guest's shell and fifteen for one
          # command have both run out on one.
          globalTimeout = 7200;
          testScript = ''
            import datetime as dt

            def booted(machine):
                """Start one guest, giving its shell four of the driver's waits."""
                machine.start()
                for attempt in range(4):
                    try:
                        machine.connect()
                        return
                    except RuntimeError as error:
                        if attempt == 3 or "Shell did not start in time" not in str(error):
                            raise

            # One after the other, so neither boot competes with the other.
            booted(server)
            server.wait_for_unit("vaultwarden.service")
            server.wait_for_open_port(8000)
            booted(client)
            client.wait_for_unit("multi-user.target")
            print(client.succeed(
                "su - alice -c '${lib.getExe walk} https://server:8000 ${tls}/ca.pem' 2>&1",
                timeout=dt.timedelta(minutes=60),
            ))
          '';
        };
      };
    };
}
