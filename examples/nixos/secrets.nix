{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    private.paperless-admin-password.restartUnits = [ "paperless-scheduler.service" ];
    sharedWith.web.paperless-admin-password = { };
  };

  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    owner = "alice";
  };
}
