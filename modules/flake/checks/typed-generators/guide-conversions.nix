{
  flake.safix.users.alice.private = {
    tls-key = { };
    tls-certificate = { };
    tls-chain = { };
    keystore-password.generator.type = "password";

    nifi-keystore = {
      format = "binary";
      generator = {
        type = "pkcs12_keystore";
        options = {
          key = "tls-key";
          certificate = "tls-certificate";
          chain = "tls-chain";
          password = "keystore-password";
          friendly_name = "nifi";
        };
      };
    };

    tls-key-pkcs8.generator = {
      type = "reencoded_private_key";
      options = {
        key = "tls-key";
        format = "pkcs8";
      };
    };
  };
}
