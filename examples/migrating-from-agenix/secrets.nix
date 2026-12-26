let
  user1 = "@user1@";
  user2 = "@user2@";
in
{
  "secret1.age".publicKeys = [
    user1
    user2
  ];
  "secret2.age".publicKeys = [ user1 ];
  "-leading-hyphen-filename.age".publicKeys = [
    user1
    user2
  ];
  "armored-secret.age" = {
    publicKeys = [ user1 ];
    armor = true;
  };
}
