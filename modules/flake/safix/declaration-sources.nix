# The editor needs provenance before choosing a file, not a second copy of the
# declarations. In particular, never evaluate a record's fields here.
{
  lib,
  users,
  groups,
  catalogue,
  path,
  root,
}:
let
  describe = definition: {
    fromFile = definition.file.safixDeclaration or false;
    file = toString definition.file;
    fields =
      if builtins.isAttrs definition.value && !(definition.value ? _type) then
        builtins.attrNames definition.value
      else
        null;
  };
  sources =
    option:
    lib.filterAttrs (_: definitions: definitions != [ ]) (
      lib.zipAttrsWith
        (
          name: definitions:
          map describe (lib.modules.mergeDefinitions [ name ] lib.types.raw definitions).defsFinal
        )
        (
          map (
            definition:
            lib.mapAttrs (_: value: {
              inherit (definition) file;
              inherit value;
            }) definition.value
          ) option.definitionsWithLocations
        )
    );
in
{
  inherit path root;
  users = sources users;
  groups = sources groups;
  catalogue = sources catalogue;
}
