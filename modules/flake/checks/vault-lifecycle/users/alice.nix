{
  flake.safix.catalogue.fleet-token.shared = true;
  flake.safix.recoveryKeys.paper = {
    recipient = "@paper@";
    note = "printed, in the safe";
  };

  flake.safix.users.alice = {
    recipient = "@alice@";
    recoveryRecipients = { };
    carries.fleet-token = { };
    private = {
      db-password = { };
      legacy-token = { };
      set-later = { };
      service-config.format = "json";
      team-token = { };
      minted-later.generator.type = "password";
      tls-key = { };
      tls-certificate = { };
      app-keystore = {
        format = "binary";
        generator = {
          type = "pkcs12_keystore";
          options = {
            key = "tls-key";
            certificate = "tls-certificate";
            password = "minted-later";
          };
        };
      };
      session-key.generator = {
        runtimeInputs = [ "coreutils" ];
        script = ''
          head -c 24 /dev/urandom | base64 -w0 >"$out/session-key"
          sha256sum <"$out/session-key" | cut -c1-16 >"$out/session-id"
        '';
        files.session-id.secret = false;
      };
      session-id = { };
    };
    sharedWith.bob.team-token = { };
  };
}
