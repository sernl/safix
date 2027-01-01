{ self, lib, ... }:
{
  perSystem =
    { pkgs, ... }:
    let
      options =
        (lib.evalModules {
          modules = [ self.flakeModules.default ];
          specialArgs = { inherit self; };
        }).options;
      consumer =
        module:
        (lib.evalModules {
          modules = [
            module
            {
              _module.check = false;
              _module.args = {
                inherit pkgs;
                utils = { };
              };
            }
          ];
        }).options.safix;

      # Force option declarations, not host configuration. A computed default
      # may need a real hostname, account or installer package to evaluate.
      collect =
        prefix: tree:
        lib.concatMap (
          name:
          let
            node = tree.${name};
            path = "${prefix}.${name}";
          in
          if lib.isOption node then
            [
              (lib.nameValuePair path (
                {
                  type = node.type.description;
                  readOnly = node.readOnly or false;
                }
                // lib.optionalAttrs (node ? defaultText) {
                  defaultText = node.defaultText;
                }
                // lib.optionalAttrs (node ? default && !(node ? defaultText) && !(node.readOnly or false)) {
                  inherit (node) default;
                }
              ))
            ]
            ++ collect path (node.type.getSubOptions node.loc)
          else
            collect path node
        ) (builtins.attrNames (removeAttrs tree [ "_module" ]));
      surface = builtins.listToAttrs (
        collect "flake.safix" options.flake.safix
        ++ lib.concatLists (
          lib.mapAttrsToList (scope: module: collect "${scope}.safix" (consumer module)) {
            nixos = ../../consume/nixos.nix;
            darwin = ../../consume/darwin.nix;
            home = ../../consume/home.nix;
            finix = ../../consume/finix.nix;
            systemManager = ../../consume/system-manager.nix;
          }
        )
      );
    in
    {
      checks.safix-compatibility =
        pkgs.runCommand "safix-compatibility"
          {
            nativeBuildInputs = [ pkgs.python3 ];
            passthru = { inherit surface; };
            optionsJSON = builtins.toJSON surface;
            passAsFile = [ "optionsJSON" ];
          }
          ''
            python3 ${./compatibility/compare.py} "$optionsJSONPath" ${../../../schema} ${./compatibility/floor.json}
            touch "$out"
          '';
    };
}
