# The declarations of ./safix.toml in the nix form: the same users, the same
# custody, and the same delivery under `flake.safix.delivery`.
{
  flake.safix = {
    users.alice = {
      recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
      private = {
        db-password = { };
        db-host = { };
        github-token = { };
        gitlab-token = { };
        own-field = { };
        tls.format = "binary";
      };
      sharedWith.bob.gitlab-token = { };
      carries.signing-key = { };
    };
    users.bob = {
      recipient = "age1fixturedeclbbb0000000000000000000000000000000000000000000000";
      private = {
        service-config = { };
        api-key = { };
      };
      carries.signing-key = { };
    };
    catalogue.signing-key = { };

    delivery = {
      entries = {
        db-password = {
          description = "Database password";
          asPath = true;
          redact = true;
        };
        db-host = {
          description = "Database host";
          required = false;
        };
        database-url = {
          description = "Connection string";
          composed = "postgres://app:\${DB_PASSWORD}@\${DB_HOST}/app";
        };
        github-token.required.atLeastOne = [ "forge" ];
        gitlab-token.required.atLeastOne = [ "forge" ];
        signing-key.encoding = "base64";
        service-config.description = "Service configuration";
        port = {
          extract = {
            format = "json";
            pointer = "/server/port";
            from = "service-config";
          };
          redact = false;
        };
        own-field.extract = {
          format = "ini";
          pointer = "/section/key";
        };
        tls.description = "Certificate, chain and key";
        tls-certificate = {
          type = "x509_certificate";
          from = "tls";
          format = "der";
          asPath = true;
          redact = true;
        };
        tls-chain = {
          type = "x509_certificate_chain";
          from = "TLS";
          required = false;
        };
        api-key.variable = "SERVICE_API_KEY";
      };
      scopes = {
        database = {
          secrets = [
            "db-password"
            "db-host"
            "database-url"
          ];
          redact = true;
        };
        forge.secrets = [
          "github-token"
          "gitlab-token"
        ];
      };
    };
  };
}
