# The typed generators' vocabulary, as the resolver reads it.
#
# A generator that sets `type` mints from the type and its options rather than
# from a script. This file holds what evaluation needs to know about each type:
# the options it takes, the bounds and defaults of each, the further roles it
# writes, and whether it runs a fragment inside the envelope. `effective`
# reads a declaration's options into the full set with every default written
# out, which is what the projection carries and what the definition digest
# covers; a declaration that writes a default out and one that leaves it
# implicit therefore project the same record.
#
# The Rust resolver for `safix.toml` carries the same table
# (`crates/safix-core/src/typed/options.rs`), and the declaration-file check
# compares the two projections on the same file, so a rule changed in one
# place and not the other is a red check rather than a drift.
{ lib }:
let
  # type -> the options it takes, in the order a refusal lists them.
  accepted = {
    password = [
      "length"
      "charset"
    ];
    passphrase = [
      "words"
      "separator"
    ];
    mnemonic = [
      "algorithm"
      "words"
      "language"
    ];
    hex = [ "bytes" ];
    base64 = [ "bytes" ];
    uuid = [ ];
    command = [ "command" ];
    rsa_private_key = [ "bits" ];
    openpgp_private_key = [
      "user_id"
      "algorithm"
      "bits"
      "capabilities"
    ];
    ssh_private_key = [
      "algorithm"
      "bits"
      "comment"
    ];
    wireguard_private_key = [ ];
    jwk_private_key = [
      "algorithm"
      "bits"
      "kid"
    ];
    age_identity = [ "hybrid" ];
    x509_identity = [
      "san"
      "usages"
      "valid_for"
      "issuer"
      "algorithm"
    ];
    dhparams = [
      "group"
      "bits"
    ];
    pkcs12_keystore = [
      "key"
      "certificate"
      "chain"
      "password"
      "empty_password"
      "friendly_name"
    ];
    reencoded_private_key = [
      "key"
      "format"
    ];
  };

  # type -> the options that name entries its value is derived from, in the
  # order `dependencies` is projected in.
  sources = {
    pkcs12_keystore = [
      "key"
      "certificate"
      "chain"
      "password"
    ];
    reencoded_private_key = [ "key" ];
  };

  # The entries a declaration's options name, which is what the projection
  # carries as the generator's `dependencies`.
  dependenciesOf =
    type: options:
    map (name: options.${name}) (
      lib.filter (name: builtins.isString (options.${name} or null)) (sources.${type} or [ ])
    );

  # type -> the roles a further output may name, beyond the primary value.
  roles = {
    wireguard_private_key = [ "public" ];
    ssh_private_key = [ "public" ];
    rsa_private_key = [ "public" ];
    jwk_private_key = [ "public" ];
    age_identity = [ "recipient" ];
    openpgp_private_key = [
      "public"
      "fingerprint"
    ];
    x509_identity = [
      "certificate"
      "private_key"
    ];
  };

  # Roles holding private material, which a public output may not receive.
  privateRoles = [ "private_key" ];

  # The types whose mint runs a fragment inside the envelope.
  fragmentTypes = [
    "command"
    "x509_identity"
  ];

  # What the x509 fragment needs from nixpkgs; a command brings its own.
  runtimeInputsOf =
    type:
    if type == "x509_identity" then
      [
        "openssl"
        "coreutils"
      ]
    else
      [ ];

  kinds = builtins.attrNames accepted;

  fail = message: {
    errors = [ message ];
    options = { };
  };
  ok = options: {
    errors = [ ];
    inherit options;
  };

  # Read one option of a type, check its kind, and hand it to `k`, or fail.
  read =
    type: declared: name: check: what: default: k:
    if !(declared ? ${name}) then
      k default
    else if check declared.${name} then
      k declared.${name}
    else
      fail "${type}.${name} must be ${what}";

  string =
    type: declared: name: default:
    read type declared name builtins.isString "a string" default;
  integer =
    type: declared: name: default:
    read type declared name builtins.isInt "a whole number" default;
  boolean =
    type: declared: name: default:
    read type declared name builtins.isBool "true or false" default;
  list =
    type: declared: name: default:
    read type declared name (
      v: builtins.isList v && lib.all builtins.isString v
    ) "a list of strings" default;

  bounded =
    type: declared: name: default: low: high: k:
    integer type declared name default (
      value:
      if value >= low && value <= high then
        k value
      else
        fail "${type}.${name} must be from ${toString low} to ${toString high}; ${toString value} is outside that bound"
    );

  oneOf =
    type: declared: name: default: allowed: k:
    string type declared name default (
      value:
      if builtins.elem value allowed then
        k value
      else
        fail "${type}.${name} must be one of ${lib.concatStringsSep ", " allowed}; '${value}' is not"
    );

  hasControl = value: builtins.match "[^[:cntrl:]]*" value == null;
  blank = value: builtins.match "[[:space:]]*" value != null;

  label =
    type: declared: name: required: k:
    if !(declared ? ${name}) then
      if required then fail "${type} requires ${name}" else k null
    else
      string type declared name null (
        value:
        if hasControl value then
          fail "${type}.${name} may not contain control characters"
        else if required && blank value then
          fail "${type}.${name} may not be empty"
        else
          k value
      );

  # The name of an entry, or `<owner>/<name>` for another person's public
  # output.
  entry =
    type: declared: name: required: k:
    if !(declared ? ${name}) then
      if required then fail "${type} requires ${name}" else k null
    else
      string type declared name null (
        value:
        if builtins.match "([a-z0-9][a-z0-9_-]*/)?[a-z0-9][a-z0-9_-]*" value != null then
          k value
        else
          fail "${type}.${name} must name an entry; '${value}' is not a name"
      );

  rsaBits =
    type: declared: rsa: default: k:
    if !rsa && declared ? bits then
      fail "${type}.bits is valid only with algorithm = \"rsa\""
    else
      bounded type declared "bits" default 2048 8192 k;

  # A non-empty, duplicate-free subset of a two-member vocabulary, in the
  # vocabulary's order.
  subset =
    type: name: items: vocabulary:
    let
      unknown = lib.filter (item: !(builtins.elem item vocabulary)) items;
      twice = lib.filter (item: lib.count (other: other == item) items > 1) items;
    in
    if items == [ ] then
      fail "${type}.${name} may not be empty"
    else if unknown != [ ] then
      fail "${type}.${name} may hold only ${builtins.elemAt vocabulary 0} and ${builtins.elemAt vocabulary 1}; '${builtins.head unknown}' is neither"
    else if twice != [ ] then
      fail "${type}.${name} names '${builtins.head twice}' twice"
    else
      ok (lib.filter (item: builtins.elem item items) vocabulary);

  dnsName =
    name:
    let
      bare = lib.removePrefix "*." name;
      labels = lib.splitString "." bare;
      goodLabel =
        l:
        l != ""
        && builtins.stringLength l <= 63
        && builtins.match "[A-Za-z0-9-]*" l != null
        && !(lib.hasPrefix "-" l)
        && !(lib.hasSuffix "-" l);
    in
    name != "" && builtins.stringLength name <= 253 && lib.all goodLabel labels;

  octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])";
  ipv4 = address: builtins.match "${octet}\\.${octet}\\.${octet}\\.${octet}" address != null;
  ipv6 =
    address:
    let
      halves = lib.splitString "::" address;
      groups = part: if part == "" then [ ] else lib.splitString ":" part;
      hexGroup = g: builtins.match "[0-9A-Fa-f]{1,4}" g != null;
      # The last group may be a dotted IPv4 address, counting as two groups.
      weigh =
        gs:
        let
          last = if gs == [ ] then null else lib.last gs;
          embedded = last != null && ipv4 last;
          hexes = if embedded then lib.init gs else gs;
        in
        if lib.all hexGroup hexes then builtins.length hexes + (if embedded then 2 else 0) else null;
      count = builtins.length halves;
    in
    if count == 1 then
      weigh (groups address) == 8
    else if count == 2 then
      let
        left = groups (builtins.elemAt halves 0);
        right = groups (builtins.elemAt halves 1);
        leftOk = left == [ ] || lib.all hexGroup left;
        rightWeight = weigh right;
      in
      leftOk && rightWeight != null && builtins.length left + rightWeight <= 7
    else
      false;

  parseSan =
    entry:
    if lib.hasPrefix "dns:" entry then
      if dnsName (lib.removePrefix "dns:" entry) then
        null
      else
        "x509_identity.san entry '${entry}' is not a DNS name"
    else if lib.hasPrefix "ip:" entry then
      let
        address = lib.removePrefix "ip:" entry;
      in
      if ipv4 address || ipv6 address then
        null
      else
        "x509_identity.san entry '${entry}' is not an IP address"
    else
      "x509_identity.san entry '${entry}' must be written dns:<name> or ip:<address>";

  # `<n>d`, read as the Rust reader reads it: leading zeros allowed, and
  # anything over four significant digits is out of bound before it is read.
  validDays =
    text:
    let
      m = builtins.match "0*([0-9]+)d" text;
      digits = if m == null then null else builtins.head m;
    in
    if digits == null || builtins.stringLength digits > 4 then null else builtins.fromJSON digits;

  # Each type's reading, as a continuation chain: every step either fails
  # with the sentence the Rust reader gives or passes its value on.
  readers = {
    password =
      d:
      bounded "password" d "length" 32 1 4096 (
        length:
        oneOf "password" d "charset" "alphanumeric" [ "alphanumeric" "ascii" ] (
          charset: ok { inherit length charset; }
        )
      );

    passphrase =
      d:
      label "passphrase" d "separator" false (
        given:
        let
          separator = if given == null then "-" else given;
        in
        if separator == "" then
          fail "passphrase.separator may not be empty"
        else
          bounded "passphrase" d "words" 7 6 32 (words: ok { inherit words separator; })
      );

    mnemonic =
      d:
      oneOf "mnemonic" d "algorithm" "bip39" [ "bip39" ] (
        algorithm:
        oneOf "mnemonic" d "language" "english" [ "english" ] (
          language:
          integer "mnemonic" d "words" 24 (
            words:
            if
              builtins.elem words [
                12
                15
                18
                21
                24
              ]
            then
              ok { inherit algorithm words language; }
            else
              fail "mnemonic.words must be one of 12, 15, 18, 21 or 24; ${toString words} is not"
          )
        )
      );

    hex = d: bounded "hex" d "bytes" 32 1 4096 (bytes: ok { inherit bytes; });
    base64 = d: bounded "base64" d "bytes" 32 1 4096 (bytes: ok { inherit bytes; });
    uuid = _: ok { };
    wireguard_private_key = _: ok { };

    command =
      d:
      if !(d ? command) then
        fail "command requires command"
      else
        string "command" d "command" null (
          command: if blank command then fail "command.command may not be empty" else ok { inherit command; }
        );

    rsa_private_key = d: rsaBits "rsa_private_key" d true 2048 (bits: ok { inherit bits; });

    openpgp_private_key =
      d:
      label "openpgp_private_key" d "user_id" true (
        user_id:
        oneOf "openpgp_private_key" d "algorithm" "ed25519" [ "ed25519" "rsa" ] (
          algorithm:
          rsaBits "openpgp_private_key" d (algorithm == "rsa") 3072 (
            bits:
            list "openpgp_private_key" d "capabilities" null (
              declared:
              let
                capabilities =
                  if declared == null then
                    ok [
                      "sign"
                      "encrypt"
                    ]
                  else
                    subset "openpgp_private_key" "capabilities" declared [
                      "sign"
                      "encrypt"
                    ];
              in
              if capabilities.errors != [ ] then
                capabilities
              else
                ok (
                  {
                    inherit user_id algorithm;
                    capabilities = capabilities.options;
                  }
                  // lib.optionalAttrs (algorithm == "rsa") { inherit bits; }
                )
            )
          )
        )
      );

    ssh_private_key =
      d:
      oneOf "ssh_private_key" d "algorithm" "ed25519" [ "ed25519" "rsa" ] (
        algorithm:
        rsaBits "ssh_private_key" d (algorithm == "rsa") 3072 (
          bits:
          label "ssh_private_key" d "comment" false (
            comment:
            ok (
              {
                inherit algorithm;
              }
              // lib.optionalAttrs (algorithm == "rsa") { inherit bits; }
              // lib.optionalAttrs (comment != null) { inherit comment; }
            )
          )
        )
      );

    jwk_private_key =
      d:
      oneOf "jwk_private_key" d "algorithm" "ed25519" [ "ed25519" "p256" "rsa" ] (
        algorithm:
        rsaBits "jwk_private_key" d (algorithm == "rsa") 3072 (
          bits:
          label "jwk_private_key" d "kid" false (
            kid:
            if kid != null && blank kid then
              fail "jwk_private_key.kid may not be empty"
            else
              ok (
                {
                  inherit algorithm;
                }
                // lib.optionalAttrs (algorithm == "rsa") { inherit bits; }
                // lib.optionalAttrs (kid != null) { inherit kid; }
              )
          )
        )
      );

    # A named group is written `ffdhe<size>`; `bits` belongs to a generated
    # one, and is read after the group as the Rust reader reads it.
    dhparams =
      d:
      oneOf "dhparams" d "group" "ffdhe4096"
        [ "ffdhe2048" "ffdhe3072" "ffdhe4096" "ffdhe6144" "ffdhe8192" "generated" ]
        (
          group:
          if group != "generated" && d ? bits then
            fail "dhparams.bits is valid only with group = \"generated\""
          else
            bounded "dhparams" d "bits" 4096 2048 8192 (
              bits: ok ({ inherit group; } // lib.optionalAttrs (group == "generated") { inherit bits; })
            )
        );

    pkcs12_keystore =
      d:
      let
        type = "pkcs12_keystore";
      in
      entry type d "key" true (
        key:
        entry type d "certificate" true (
          certificate:
          entry type d "chain" false (
            chain:
            entry type d "password" false (
              password:
              boolean type d "empty_password" false (
                empty_password:
                label type d "friendly_name" false (
                  friendly_name:
                  let
                    named = lib.filter (o: o.value != null) [
                      (lib.nameValuePair "key" key)
                      (lib.nameValuePair "certificate" certificate)
                      (lib.nameValuePair "chain" chain)
                      (lib.nameValuePair "password" password)
                    ];
                    # The later option of each pair naming one entry, with the
                    # option that named it first.
                    repeated = lib.concatLists (
                      lib.imap0 (
                        index: o:
                        map (first: {
                          inherit (o) name value;
                          first = first.name;
                        }) (lib.filter (other: other.value == o.value) (lib.take index named))
                      ) named
                    );
                    again = builtins.head repeated;
                  in
                  if password != null && empty_password then
                    fail "${type} takes password or empty_password = true, not both"
                  else if password == null && !empty_password then
                    fail "${type} requires password, or empty_password = true for a keystore anyone who reads it can open"
                  else if friendly_name != null && blank friendly_name then
                    fail "${type}.friendly_name may not be empty"
                  else if repeated != [ ] then
                    fail "${type} names '${again.value}' as both ${again.first} and ${again.name}; each is an entry of its own"
                  else
                    ok (
                      lib.filterAttrs (_: value: value != null) {
                        inherit
                          key
                          certificate
                          chain
                          password
                          empty_password
                          friendly_name
                          ;
                      }
                    )
                )
              )
            )
          )
        )
      );

    reencoded_private_key =
      d:
      entry "reencoded_private_key" d "key" true (
        key:
        if !(d ? format) then
          fail "reencoded_private_key requires format"
        else
          oneOf "reencoded_private_key" d "format" null [ "pkcs8" "pkcs1" "sec1" ] (
            format: ok { inherit key format; }
          )
      );

    age_identity = d: boolean "age_identity" d "hybrid" false (hybrid: ok { inherit hybrid; });

    x509_identity =
      d:
      oneOf "x509_identity" d "issuer" "self_signed" [ "self_signed" ] (
        issuer:
        oneOf "x509_identity" d "algorithm" "p256" [ "p256" ] (
          algorithm:
          if !(d ? san) then
            fail "x509_identity requires san"
          else
            list "x509_identity" d "san" null (
              san:
              let
                bad = lib.filter (e: e != null) (map parseSan san);
              in
              if san == [ ] then
                fail "x509_identity.san may not be empty"
              else if bad != [ ] then
                fail (builtins.head bad)
              else
                list "x509_identity" d "usages" null (
                  declared:
                  let
                    usages =
                      if declared == null then
                        ok [ "server_auth" ]
                      else
                        subset "x509_identity" "usages" declared [
                          "server_auth"
                          "client_auth"
                        ];
                  in
                  if usages.errors != [ ] then
                    usages
                  else
                    string "x509_identity" d "valid_for" "30d" (
                      text:
                      let
                        days = validDays text;
                      in
                      if days == null || days < 1 || days > 200 then
                        fail "x509_identity.valid_for must be whole days from 1d to 200d; '${text}' is not"
                      else
                        ok {
                          inherit san issuer algorithm;
                          usages = usages.options;
                          valid_for = "${toString days}d";
                        }
                    )
                )
            )
        )
      );
  };
in
{
  inherit
    accepted
    roles
    sources
    dependenciesOf
    privateRoles
    fragmentTypes
    runtimeInputsOf
    kinds
    ;

  # type -> declared options -> { errors; options; }: the options with every
  # default written out, or the one sentence naming the rule they broke.
  effective =
    type: declared:
    let
      allowed = accepted.${type};
      unknown = lib.filter (name: !(builtins.elem name allowed)) (builtins.attrNames declared);
    in
    if unknown != [ ] then
      fail "${type} takes no option '${builtins.head unknown}'; it takes ${
        if allowed == [ ] then "none" else lib.concatStringsSep ", " allowed
      }"
    else
      readers.${type} declared;
}
