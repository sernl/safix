# The declarations of ./safix.toml in the nix form.
{
  flake.safix = {
    users.alice = {
      recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
      private.deploy-password = { };
    };

    delivery = {
      entries = {
        deploy-password = {
          description = "Deploy password";
          prompt = true;
        };
        otp = {
          description = "One-time code";
          stored = false;
          prompt.type = "line";
        };
        unlock-key = {
          stored = false;
          prompt = true;
          encoding = "base64";
          asPath = true;
        };
        login.composed = "alice:\${OTP}";
      };
      scopes.deploy.secrets = [
        "deploy-password"
        "login"
      ];
    };
  };
}
