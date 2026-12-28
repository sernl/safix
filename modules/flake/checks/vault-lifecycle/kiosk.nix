{
  flake.safix.machines.kiosk.pending = true;

  flake.safix.users.alice = {
    private.kiosk-code = { };
    sharedWith.kiosk.kiosk-code = { };
  };
}
