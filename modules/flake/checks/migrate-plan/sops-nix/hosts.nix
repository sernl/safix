# nosaxa's sops.secrets after sops-nix's README (Mic92/sops-nix 031cadb, lines
# 389-400), each with the values modules/sops/common.nix defaults to.
# example-key sets `neededForUsers`, which the README's does not, so that
# a phase is declared.
let
  secret =
    name: attrs:
    {
      inherit name;
      key = name;
      sopsFile = ./secrets/example.json;
      format = "json";
      path = "/run/secrets/${name}";
      mode = "0400";
      owner = null;
      group = null;
      uid = 0;
      gid = 0;
      restartUnits = [ ];
      reloadUnits = [ ];
      neededForUsers = false;
    }
    // attrs;
in
{
  nosaxa.config.sops = {
    placeholder."myservice/my_subdir/my_secret" = "<SOPS:fixture:PLACEHOLDER>";
    templates.demo = {
      content = "PASSWORD=<SOPS:fixture:PLACEHOLDER>";
      path = "/run/demo.env";
      owner = "admin";
      reloadUnits = [ "demo.service" ];
    };
    secrets = {
      example-key = secret "example-key" {
        neededForUsers = true;
        path = "/run/secrets-for-users/example-key";
      };
      "myservice/my_subdir/my_secret" = secret "myservice/my_subdir/my_secret" {
        owner = "admin";
        group = "admin";
        restartUnits = [ "myservice.service" ];
      };
    };
  };
}
