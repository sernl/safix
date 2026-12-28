# The host half of docs/guides/certificates-and-keys.md.
{
  # --8<-- [start:convert]
  safix.convertedSecrets = {
    "tls-chain.pem" = {
      from = "tls";
      type = "x509_certificate_chain";
      mode = "0444";
    };
    "tls.der" = {
      from = "tls";
      type = "x509_certificate";
      format = "der";
      restartUnits = [ "gateway.service" ];
    };
    "tls-key.pem" = {
      from = "tls";
      type = "pkcs8_private_key";
    };
  };
  # --8<-- [end:convert]
}
