# Every declaration `docs/tutorials/first-secret.md` makes. `./flake.nix` hands
# this file to `mkVault` once, and the host and home profiles reach the result
# through the flake output rather than evaluating it again.
{
  # --8<-- [start:declare]
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    recipientNote = "alice — her workstation's software identity";
  };

  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    recipientNote = "web — the host running grafana";
    owner = "alice";
  };
  # --8<-- [end:declare]

  # --8<-- [start:rotation]
  flake.safix.rotation.quarterly.every = "90d";
  # --8<-- [end:rotation]

  flake.safix.users.alice.private."grafana-admin-password".rotation = "quarterly";
  flake.safix.users.alice.sharedWith.web."grafana-admin-password" = { };

  flake.safix.users.alice.private."grafana-secret-key".generator.type = "hex";
  flake.safix.users.alice.sharedWith.web."grafana-secret-key" = { };
}
