{
  flake.safix.users.alice.private.wg-key.generator = {
    type = "wireguard_private_key";
    files.wg-public = {
      secret = false;
      output = "public";
    };
  };
  flake.safix.users.alice.private.wg-public = { };

  flake.safix.users.alice.private.deploy-key.generator = {
    type = "ssh_private_key";
    options = {
      algorithm = "ed25519";
      comment = "deploy@example.org";
    };
    files.deploy-key-pub = {
      secret = false;
      output = "public";
    };
  };
  flake.safix.users.alice.private.deploy-key-pub = { };
}
