# What `safix.toml` beside this file declares, as `flake.safix` options.
{
  flake.safix = {
    users.alice = {
      recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
      private = {
        api-token.fallback = [
          "openbao"
          "1password"
        ];
        api-token--production = { };
      };
      carries = {
        deploy-key = { };
        deploy-key--production = { };
        mail-password = { };
        mail-password--production = { };
      };
      sharedWith.bob = {
        api-token = { };
        api-token--production = { };
      };
    };
    users.bob = {
      recipient = "age1fixturedeclbbb0000000000000000000000000000000000000000000000";
      private = {
        db-url.fallback = [ "sops-file" ];
        db-url--production.fallback = [ "keepassxc" ];
        plain = { };
        plain--production = { };
      };
      carries = {
        deploy-key = { };
        deploy-key--production = { };
        mail-password = { };
        mail-password--production = { };
      };
    };
    catalogue = {
      deploy-key = {
        shared = true;
        fallback = [ "pass" ];
      };
      deploy-key--production.shared = true;
      mail-password.fallback = [ "aws-parameter-store" ];
      mail-password--production = { };
    };

    openbao.mappings.token = {
      mode = "openbao-to-safix";
      safix = {
        user = "alice";
        name = "api-token";
      };
      openbao.name = "apps/api";
    };
    pass.mappings.deploy = {
      mode = "two-way";
      safix = {
        user = "bob";
        name = "deploy-key";
      };
      pass.path = "deploy/key";
    };
    sopsFile.mappings.db = {
      mode = "sops-file-to-safix";
      safix = {
        user = "bob";
        name = "db-url";
      };
      sopsFile = {
        file = "/srv/db.yaml";
        key = "url";
        format = "yaml";
      };
    };
    awsParameterStore.mappings.archive = {
      mode = "backup";
      safix = {
        user = "alice";
        name = "mail-password";
      };
      awsParameterStore.name = "/archive/mail";
    };
    keepassxc = {
      database = "/home/bob/master.kdbx";
      mappings.db = {
        mode = "keepassxc-to-safix";
        safix = {
          user = "bob";
          name = "db-url--production";
        };
        kdbx.path = "db/production";
      };
    };
    mirrors.mail = {
      users = [
        "alice"
        "bob"
      ];
      names = [ "mail-password" ];
      awsParameterStore = {
        mode = "two-way";
        awsParameterStore.name = "/{user}/{name}";
      };
    };
    mirrors.team = {
      users = [ "alice" ];
      names = [ "api-*" ];
      onepassword = {
        mode = "1password-to-safix";
        onepassword = {
          vault = "Team";
          item = "{name}";
        };
      };
    };
  };
}
