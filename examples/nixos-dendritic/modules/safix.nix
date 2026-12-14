# safix itself: the declarations namespace at the top level, and the module
# that installs what a host holds in every host.
{ inputs, self, ... }:
{
  imports = [ inputs.safix.flakeModules.default ];

  nixos.base = {
    imports = [ inputs.safix.nixosModules.safix ];
    safix.flake = self;
  };
}
