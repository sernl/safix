# paperless on web, and the admin password it reads.
{
  flake.safix.users.alice = {
    private.paperless-admin-password.restartUnits = [ "paperless-scheduler.service" ];
    sharedWith.web.paperless-admin-password = { };
  };

  nixos.hosts.web =
    { config, ... }:
    {
      services.paperless.enable = true;
      services.paperless.passwordFile = config.safix.secrets.paperless-admin-password.path;
    };
}
