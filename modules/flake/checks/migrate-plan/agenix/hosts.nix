# system1's age.secrets from agenix's test/integration.nix (ryantm/agenix
# 60b6a60), each with the values modules/age.nix defaults to.
# named-owner sets agenix's `symlink = false`, which its test does
# not, so that a copy is declared.
let
  secret =
    name: attrs:
    {
      inherit name;
      enable = true;
      path = "/run/agenix/${name}";
      mode = "0400";
      owner = "0";
      group = "0";
      symlink = true;
    }
    // attrs;
in
{
  system1.config.age = {
    secretsDir = "/run/agenix";
    secrets = {
      disabled = {
        name = "disabled";
        enable = false;
      };
      passwordfile-user1 = secret "passwordfile-user1" {
        file = ./passwordfile-user1.age;

      };
      leading-hyphen = secret "leading-hyphen" { file = ./-leading-hyphen-filename.age; };
      named-owner = secret "named-owner" {
        file = ./secret1.age;
        owner = "getpsyched";
        group = "users";
        symlink = false;
      };
    };
  };
}
