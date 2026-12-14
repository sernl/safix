{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";

    # One line, `access-tokens = github.com=<token>`, installed where alice's
    # nix.conf includes it.
    private.nix-access-tokens.path = home: "${home.home.homeDirectory}/.config/nix/access-tokens.conf";
  };
}
