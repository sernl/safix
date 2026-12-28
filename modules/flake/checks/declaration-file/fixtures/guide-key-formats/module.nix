# The declarations of ./safix.toml in the nix form.
{
  flake.safix = {
    users.alice = {
      recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
      private.tls = { };
    };

    # --8<-- [start:convert]
    delivery.entries = {
      tls.description = "Certificate, issuer chain and private key, as PEM";
      tls_chain = {
        type = "x509_certificate_chain";
        from = "tls";
        asPath = true;
      };
      tls_key = {
        type = "pkcs8_private_key";
        from = "tls";
        asPath = true;
      };
      tls_certificate_der = {
        type = "x509_certificate";
        from = "tls";
        format = "der";
        asPath = true;
      };
    };
    # --8<-- [end:convert]

    delivery.scopes.server.secrets = [
      "tls_chain"
      "tls_key"
    ];
  };
}
