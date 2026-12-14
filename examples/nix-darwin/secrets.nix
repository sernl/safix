# Every declaration the nix-darwin example makes: one person, one Mac and one
# entry. `./flake.nix` hands this file to `mkVault`.
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    recipientNote = "alice, example identity, decrypts nothing";

    private.restic-password.restartUnits = [ "org.nixos.restic-backup" ];
    sharedWith.studio.restic-password = { };
  };

  flake.safix.machines.studio = {
    recipient = "age1examplestudio00000000000000000000000000000000000000000000";
    recipientNote = "studio, the age form of its ed25519 host key";
    owner = "alice";
  };
}
