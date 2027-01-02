{
  lib,
  pkgs,
  registry,
  retainRoot ? false,
  validator ?
    if pkgs.stdenv.buildPlatform == pkgs.stdenv.hostPlatform then
      pkgs.safix
    else
      pkgs.pkgsBuildBuild.safix,
}:
let
  inherit (registry.signingRoots) declarations documents;
  source = path: documents + "/${path}";
  member =
    path:
    if !builtins.pathExists (source path) then
      null
    else if retainRoot then
      "${documents}/${path}"
    else
      source path;
  placements = lib.concatMap builtins.attrValues (builtins.attrValues registry.placements);
  grouped = lib.groupBy (p: p.file) placements;

  # Evaluation cannot tell us which publicValue calls contributed to the system.
  public = lib.any (p: p.public != null && builtins.pathExists (source p.public));
  inventory =
    file: entries:
    let
      first = builtins.head entries;
      paths = lib.concatMap (p: [
        p.file
        p.public
        p.definitionRecord
        p.stampRecord
        p.audienceRecord
      ]) entries;
    in
    {
      owners = lib.concatStringsSep ", " (lib.unique (map (p: p.owner) entries));
      directory = builtins.dirOf (if first.logicalFile == null then file else first.logicalFile);
      statement = member first.statement;
      members = lib.genAttrs (lib.filter (path: path != null) paths) member;
    };
  plan =
    installed:
    let
      # Only the index is context-free; members retain their store dependencies.
      index = path: builtins.unsafeDiscardStringContext (toString path);
      required = lib.genAttrs (map index installed) (_: true);
      selected = lib.filterAttrs (
        file: entries: required ? ${index (source file)} || public entries
      ) grouped;
    in
    pkgs.writeText "safix-verification.json" (
      builtins.toJSON {
        inherit (registry.signing) signers;
        roster = declarations + "/.safix/roster";
        files = lib.mapAttrs inventory selected;
      }
    );
  check = installed: manifest: ''
    export HOME="$(mktemp -d)"
    export TMPDIR="$(mktemp -d)"
    export PATH="${pkgs.buildPackages.openssh}/bin:$PATH"
    ${validator}/bin/safix install --check-mode=signed --ignore-passwd ${manifest} < ${plan installed}
  '';
in
{
  manifestCheck = installed: check installed ''"$out"'';
  publicCheck = pkgs.runCommand "safix-public-outputs" { } ''
    ${check [ ] "-"}
    touch "$out"
  '';
}
