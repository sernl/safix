# How the rules about entries speak of one declared `stored = false`: the
# delivery declarations name it, no user holds it, and saying only that no user
# holds it would send its owner looking for a missing value.
#
# `registry.unstored` holds the placement name each such entry would have. It is
# read off the declarations alone, never off `placements`, whose own rules use
# these sentences.
{ }:
{
  isUnstored = registry: name: builtins.elem name (registry.unstored or [ ]);

  # Why a mapping cannot name `name` of `user`, who holds no such placement.
  notHeld =
    registry: at: user: name:
    if builtins.elem name (registry.unstored or [ ]) then
      "${at} names '${name}', which is declared stored = false: safix run asks for it each run, and no store holds or receives it"
    else
      "${at} names the secret '${name}', which flake.safix.users.${user} does not hold";
}
