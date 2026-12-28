# `fallback`: the stores an entry is read from at delivery when safix holds no
# value for it. An entry names store targets, and the address is the one a
# mapping of that target already declares, so what this file computes is which
# mapping that is.
#
# The Rust half is `crates/safix-core/src/declaration_file/fallback.rs`, and
# `checks.safix-declaration-file-agreement` holds the two lists of stores that
# may be named to the one the editor schema offers.
{ lib }:
let
  wordOf = {
    keepassxc = "keepassxc";
    pass = "pass";
    bitwarden = "bitwarden";
    onepassword = "1password";
  }
  // lib.mapAttrs (_: target: target.word) (import ./store-targets.nix { inherit lib; });
  attributeOf = lib.mapAttrs' (attribute: word: lib.nameValuePair word attribute) wordOf;

  # The stores that may not be named, each with why its "no such item" can also
  # mean that the item is there and withheld, or how a file would decide who is
  # sent the operator's session.
  withheld = {
    bitwarden = "bw lists only the collections this account was granted, and leaves the others out without saying so";
    sops-file = "a SOPS file names the key services that open it, and sops would take your cloud session to the ones the file chose";
    secret-service = "a search of a locked or unreachable collection can answer with no item";
    lastpass = "lpass lists a restricted shared folder without the items this account may not see";
    protonpass = "pass-cli lists what it was granted and does not say what it left out";
    dashlane = "dcli answers from its local copy and does not say what it left out";
    bws = "bws lists only the secrets its access token was granted, and leaves the others out without saying so";
    passbolt = "passbolt answers for a resource this account may not open as for one that does not exist";
    keeper = "Keeper Commander answers for a record that is not shared with this account as for one that does not exist";
    gopass = "gopass lists the stores it has mounted and does not say that one is missing";
    scaleway-secret-manager = "scw is asked for a listing filtered by name, which does not say what it left out";
    infisical = "infisical prints nothing for a name its token may not read, as for one that does not exist";
    fly = "Fly.io never returns a stored value";
    cloudflare = "Cloudflare Secrets Store never returns a stored value";
    cloudflare-worker = "Cloudflare never returns a Worker's secret";
    vercel = "Vercel never returns a sensitive variable";
    gitlab = "the repository names the GitLab instance your token is sent to, and curl reads no setting of yours that names it";
  };
  admitted = lib.filter (word: !(withheld ? ${word})) (builtins.attrNames attributeOf);

  readsStore = mode: mode == "two-way" || lib.hasSuffix "-to-safix" mode;
in
{
  inherit admitted;

  # `placements` with each entry's `fallback` as target and mapping, and every
  # refusal as a message. `mappings` is target attribute -> list of mappings.
  make =
    {
      placements,
      mappings,
      refuse,
    }:
    let
      # What the words say of one entry, whatever its holder. The owner's
      # placements are read because a grantee's carry no other generator.
      wordRefusals =
        name: p:
        let
          minted =
            p.generator != null
            || lib.any (
              other: other.origin != "shared" && other.generator != null && other.generator.files ? ${name}
            ) (builtins.attrValues placements.${p.owner});
          at = "flake.safix.users.${p.owner}'s '${name}'";
          repeated = lib.filter (word: lib.count (other: other == word) p.fallback > 1) p.fallback;
          named = lib.filter (word: withheld ? ${word}) p.fallback;
          unknown = lib.filter (word: !(attributeOf ? ${word})) p.fallback;
        in
        lib.optional minted "${at} sets fallback on a generated entry, which safix generate fills"
        ++ lib.optional p.intermediary "${at} sets fallback on an intermediary, which is never delivered"
        ++ lib.optional (repeated != [ ]) "${at} names the fallback '${builtins.head repeated}' twice"
        ++ map (
          word: "${at} names the fallback '${word}', which no missing value is read from: ${withheld.${word}}"
        ) named
        ++ map (
          word:
          "${at} names the fallback '${word}', which is not one of ${lib.concatStringsSep ", " admitted}"
        ) unknown;

      # The mapping of one store that reads this entry: { id; } or { refusal; }.
      # Two placements that agree on file and key are one value, so the mapping
      # of an entry's owner, or of any carrier of a shared one, answers for all.
      mappingFor =
        name: p: word:
        let
          at = "flake.safix.users.${p.owner}'s '${name}'";
          covers =
            m:
            let
              other = placements.${m.safix.user}.${m.safix.name} or null;
            in
            other != null && other.file == p.file && other.key == p.key;
          mapped = lib.filter covers mappings.${attributeOf.${word}};
          reading = lib.filter (m: readsStore m.mode) mapped;
          first = builtins.head mapped;
        in
        if builtins.length reading == 1 then
          { inherit (builtins.head reading) id; }
        else if mapped == [ ] then
          {
            refusal = "${at} names the fallback '${word}', and no ${word} mapping covers it; map it with mode ${word}-to-safix or two-way";
          }
        else if reading == [ ] then
          {
            refusal = "${at} names the fallback '${word}', and its mapping '${first.id}' is ${first.mode}, which never reads the store; the mode has to be ${word}-to-safix or two-way";
          }
        else
          {
            refusal = "${at} names the fallback '${word}', and several of its mappings could answer: ${
              lib.concatStringsSep ", " (map (m: m.id) reading)
            }";
          };

      judged =
        name: p:
        let
          words = wordRefusals name p;
          found = map (word: { inherit word; } // mappingFor name p word) p.fallback;
        in
        {
          refusals =
            if words != [ ] then words else lib.concatMap (f: lib.optional (f ? refusal) f.refusal) found;
          fallback = map (f: {
            target = f.word;
            mapping = f.id;
          }) found;
        };
    in
    {
      violations = lib.concatLists (
        lib.mapAttrsToList (
          _: held:
          lib.concatLists (
            lib.mapAttrsToList (
              name: p: lib.optionals (p ? fallback && p.origin != "shared") (judged name p).refusals
            ) held
          )
        ) placements
      );

      placements = lib.mapAttrs (
        _:
        lib.mapAttrs (
          name: p:
          if !(p ? fallback) then
            p
          else
            let
              one = judged name p;
            in
            if one.refusals != [ ] then
              refuse (builtins.head one.refusals)
            else
              p // { inherit (one) fallback; }
        )
      ) placements;
    };
}
