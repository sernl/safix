{
  flake.safix.catalogue.fleet-token.shared = true;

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
