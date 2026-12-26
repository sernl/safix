# host1 from agenix-rekey's examples/simple/flake.nix (oddlama/agenix-rekey
# 11b98ab), with a generated secret added, each secret with the values
# modules/agenix-rekey.nix defaults to.
let
  secret =
    name: attrs:
    {
      inherit name;
      enable = true;
      path = "/run/agenix/${name}";
      mode = "0400";
      owner = "0";
      group = "0";
      symlink = true;
      intermediary = false;
      generator = null;
    }
    // attrs;
in
{
  host1.config.age = {
    secretsDir = "/run/agenix";
    rekey = {
      hostPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOy3dC8cCbucumHphroUzZUTKkM0jL3mG3+tkeAWgIdX";
      masterIdentities = [
        {
          identity = ./yubikey-identity.pub;
          pubkey = null;
        }
      ];
      extraEncryptionPubkeys = [ ];
      storageMode = "local";
      localStorageDir = ./secrets/rekeyed/host1;
      cacheDir = "/tmp/agenix-rekey.\"$UID\"";
    };
    secrets = {
      root-pw-hash = secret "root-pw-hash" { rekeyFile = ./root-pw-hash.age; };
      wifi = secret "wifi" {
        rekeyFile = ./wifi.age;
        generator = {
          script = "alnum";
          dependencies = [ ];
          tags = [ "network" ];
        };
      };
      signing-key = secret "signing-key" {
        rekeyFile = ./signing-key.age;
        intermediary = true;
      };
    };
  };
}
