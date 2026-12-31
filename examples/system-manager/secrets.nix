{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    private.restic-password.restartUnits = [ "archive-backup.service" ];
    sharedWith.archive.restic-password = { };
  };

  flake.safix.machines.archive = {
    recipient = "age1examplearchive00000000000000000000000000000000000000000000";
    owner = "alice";
  };
}
