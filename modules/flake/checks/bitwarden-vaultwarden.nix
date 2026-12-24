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
# `bw` has no register command; the check states the server it registers
# against and the client is configured over plain http on the test network,
# so TLS trust is not exercised. Nothing reaches a network beyond the two VMs.
{ lib, ... }:
{
  perSystem =
    { pkgs, self', ... }:
    let
      register = pkgs.writers.writePython3Bin "register" {
        libraries = [ pkgs.python3Packages.cryptography ];
        flakeIgnore = [ "E501" ];
      } (builtins.readFile ./bitwarden-vaultwarden/register.py);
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
        text = builtins.readFile ./bitwarden-vaultwarden/walk.sh;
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
                DOMAIN = "http://server:8000";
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
          testScript = ''
            # One machine after the other: booted together on a loaded builder,
            # neither offers its shell within the driver's deadline.
            server.start()
            server.wait_for_unit("vaultwarden.service")
            server.wait_for_open_port(8000)
            client.start()
            client.wait_for_unit("multi-user.target")
            print(client.succeed("su - alice -c '${lib.getExe walk} http://server:8000' 2>&1"))
          '';
        };
      };
    };
}
