{
  flake.safix = {
    users.alice.recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";

    # --8<-- [start:entry]
    users.alice.private.stripe_key.fallback = [
      "openbao"
      "1password"
    ];

    openbao.mappings.stripe = {
      mode = "openbao-to-safix";
      safix = {
        user = "alice";
        name = "stripe_key";
      };
      openbao = {
        name = "shop/stripe";
        key = "key";
      };
    };

    onepassword.mappings.stripe = {
      mode = "1password-to-safix";
      safix = {
        user = "alice";
        name = "stripe_key";
      };
      onepassword = {
        vault = "Shop";
        item = "Stripe";
      };
    };
    # --8<-- [end:entry]
  };
}
