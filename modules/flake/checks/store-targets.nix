# The refusals evaluation makes for the store targets registered in
# ../safix/store-targets.nix, each against a declaration that earns it and beside
# one that earns none, held against literals.
#
# What every target shares (an unknown entry, two mappings at one address, a
# generated entry pulled into) comes from ../safix/store-target.nix and is held
# through one target; what is held per target is what its own module adds.
# Dropping a rule there empties its field here, and a rule that starts refusing
# the sound declaration fills `sound`.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      targets = import ../safix/store-targets.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      typed =
        optionType: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = optionType; }; }
            { value = definition; }
          ];
        }).config.value;

      registry.users = typed (lib.types.attrsOf types.profile) {
        alice = {
          recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
          private.tok = { };
          private.other = { };
          private.minted.generator.script = ''printf '%s' x > "$out/minted"'';
          private.minted.generator.files.minted-pub.secret = false;
          private.minted-pub = { };
        };
      };

      mapping = key: mode: name: side: {
        inherit mode;
        safix = {
          user = "alice";
          inherit name;
        };
        ${key} = side;
      };

      violations =
        key: record: targets.${key}.violationsOf registry (typed targets.${key}.declaration.type record);

      sops = mode: side: violations "sopsFile" { mappings.a = mapping "sopsFile" mode "tok" side; };
      foreign = "/srv/billing/secrets.yaml";

      classic = "age1fixtureaaa00000000000000000000000000000000000000000000000";
      team = recipients: {
        path = "deploy/team.env.age";
        allRecipientsAfterWrite = recipients;
      };
      age =
        files: mode: side:
        violations "ageDotenv" {
          inherit files;
          mappings.a = mapping "ageDotenv" mode "tok" side;
        };
      token = {
        file = "team";
        key = "TOKEN";
      };

      one =
        key: settings: mode: side:
        violations key (settings // { mappings.a = mapping key mode "tok" side; });
      entry = key: path: one key { } "backup" { inherit path; };
      secret =
        side:
        one "kubernetes" { context = "fixture"; } "two-way" (
          {
            namespace = "app";
            secret = "web";
            key = "token";
          }
          // side
        );
      item =
        side:
        one "macosKeychain" { } "two-way" (
          {
            service = "web";
            account = "alice";
          }
          // side
        );
      setec = server: name: one "setec" { inherit server; } "two-way" { inherit name; };
      bao = side: one "openbao" { } "two-way" ({ name = "apps/db"; } // side);
      aws = key: name: one key { } "two-way" { inherit name; };
      doppler =
        settings: name:
        one "doppler" (
          {
            project = "backend";
            config = "prd";
          }
          // settings
        ) "two-way" { inherit name; };
      infisical =
        settings: name:
        one "infisical" (
          {
            project = "p-1";
            environment = "prod";
          }
          // settings
        ) "two-way" { inherit name; };
    in
    {
      checks.safix-store-targets = mkStructuralCheck {
        name = "safix-store-targets";
        actual = {
          sound = violations "sopsFile" {
            mappings = {
              push = mapping "sopsFile" "safix-to-sops-file" "minted" {
                file = foreign;
                key = "billing/token";
              };
              pull = mapping "sopsFile" "sops-file-to-safix" "tok" {
                file = "legacy/secrets.yaml";
                key = "hosts/0";
              };
            };
          };
          ontoPublic = violations "sopsFile" {
            mappings =
              lib.mapAttrs
                (
                  key: mode:
                  mapping "sopsFile" mode "minted-pub" {
                    inherit key;
                    file = foreign;
                  }
                )
                {
                  a = "sops-file-to-safix";
                  b = "two-way";
                  c = "safix-to-sops-file";
                  d = "backup";
                };
          };
          shared = violations "sopsFile" {
            mappings = {
              a = mapping "sopsFile" "safix-to-sops-file" "tok" {
                file = foreign;
                key = "k";
              };
              b = mapping "sopsFile" "safix-to-sops-file" "other" {
                file = foreign;
                key = "k";
              };
              c = mapping "sopsFile" "two-way" "minted" {
                file = foreign;
                key = "l";
              };
              d = mapping "sopsFile" "backup" "absent" {
                file = foreign;
                key = "m";
              };
              sops-file = mapping "sopsFile" "backup" "tok" {
                file = foreign;
                key = "n";
                fields.username = "alice";
              };
            };
          };
          sopsFile = {
            governed = sops "sops-file-to-safix" {
              file = "secrets/safix/users/alice/secrets.yaml";
              key = "tok";
            };
            metadata = sops "sops-file-to-safix" {
              file = foreign;
              key = "sops/mac";
            };
            emptyPart = sops "sops-file-to-safix" {
              file = foreign;
              key = "a//b";
            };
            record = sops "safix-to-sops-file" {
              file = foreign;
              key = "safix-sync-state/a";
            };
            dotenvRecord = sops "safix-to-sops-file" {
              file = "app.env";
              key = "SAFIX_SYNC_STATE_A";
            };
          };
          ageDotenv = {
            sound = age { team = team [ classic ]; } "two-way" token;
            pullWithoutRecipients = age { team = team [ ]; } "age-dotenv-to-safix" token;
            writesWithoutRecipients = lib.concatMap (mode: age { team = team [ ]; } mode token) [
              "safix-to-age-dotenv"
              "two-way"
              "backup"
            ];
            undeclaredFile = age { } "age-dotenv-to-safix" token;
            badKey = age { team = team [ ]; } "age-dotenv-to-safix" {
              file = "team";
              key = "a-b";
            };
            mixed = age {
              team = team [
                classic
                "age1pq1fixture"
              ];
            } "backup" token;
            twoNames = age {
              team = team [ classic ];
              again = team [ classic ];
            } "backup" token;
          };
          passTree = {
            sound = entry "gopass" "team/web" ++ entry "passage" "team/web";
            option = entry "gopass" "-c";
            folder = entry "passage" "team/";
            outside = entry "passage" "team/../../web";
            record = entry "gopass" "team/web.safix-sync-state";
          };
          ejson = {
            sound = one "ejson" { } "ejson-to-safix" {
              file = "app.ejson";
              key = "api/token";
            };
            writes =
              lib.concatMap
                (
                  mode:
                  one "ejson" { } mode {
                    file = "app.ejson";
                    key = "api/token";
                  }
                )
                [
                  "safix-to-ejson"
                  "two-way"
                  "backup"
                ];
            readable = one "ejson" { } "ejson-to-safix" {
              file = "app.ejson";
              key = "api/_note";
            };
          };
          kubernetes = {
            sound = secret { };
            noContext = one "kubernetes" { } "backup" {
              namespace = "app";
              secret = "web";
              key = "token";
            };
            badName = secret { secret = "Web"; };
            badKey = secret { key = "a/b"; };
            record = secret { secret = "web.safix-sync-state"; };
          };
          macosKeychain = {
            sound = item { };
            lineBreak = item { account = "a\nb"; };
            record = item { service = "web.safix-sync-state"; };
          };
          setec = {
            sound = setec "https://secrets.example.ts.net" "prod/token";
            noServer = setec null "prod/token";
            clear = setec "http://secrets.example.ts.net" "prod/token";
            flag = setec "https://secrets.example.ts.net" "-json";
            record = setec "https://secrets.example.ts.net" "prod/token.safix-sync-state";
          };
          openbao = {
            sound = bao { };
            folder = bao { name = "apps/"; };
            key = bao { key = "a=b"; };
            record = bao { name = "apps/db.safix-sync-state"; };
          };
          aws = {
            sound = aws "awsSecretsManager" "app/db" ++ aws "awsParameterStore" "/app/db";
            suffix = aws "awsSecretsManager" "app/db-abc123";
            relative = aws "awsParameterStore" "app/db";
            record = aws "awsParameterStore" "/app/db.safix-sync-state";
          };
          configStores = {
            sound = doppler { } "DB_PASSWORD" ++ infisical { } "DB_PASSWORD";
            noConfig = doppler { config = null; } "DB_PASSWORD";
            folder = infisical { path = "backend/"; } "DB_PASSWORD";
            reserved = doppler { } "DOPPLER_CONFIG";
            record = infisical { } "DB_PASSWORD_SAFIX_SYNC_STATE";
          };
        };
        expected = {
          sound = [ ];
          ontoPublic = [
            "flake.safix.sopsFile.mappings.a is sops-file-to-safix into flake.safix.users.alice.minted-pub, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted"
            "flake.safix.sopsFile.mappings.b is two-way into flake.safix.users.alice.minted-pub, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted"
          ];
          shared = [
            "flake.safix.sopsFile.mappings.d names the secret 'absent', which flake.safix.users.alice does not hold"
            "flake.safix.sopsFile.mappings.c is two-way into flake.safix.users.alice.minted, which a generator also produces — two producers for one value, and the winner is whichever ran last"
            "flake.safix.sopsFile.mappings a and b both name /srv/billing/secrets.yaml#k"
            "flake.safix.sopsFile.mappings.sops-file is named 'sops-file', which sync and audit read as a target keyword rather than a mapping name"
            "flake.safix.sopsFile.mappings.sops-file declares the field 'username', and sops-file cannot carry it: accepting the declaration would mean writing less than it says"
          ];
          sopsFile = {
            governed = [
              "flake.safix.sopsFile.mappings.a is sops-file-to-safix for 'secrets/safix/users/alice/secrets.yaml#tok', which is a file safix governs itself"
            ];
            metadata = [
              "flake.safix.sopsFile.mappings.a names '/srv/billing/secrets.yaml#sops/mac', which is the file's own SOPS metadata"
            ];
            emptyPart = [
              "flake.safix.sopsFile.mappings.a names '/srv/billing/secrets.yaml#a//b', which has an empty part in its key path"
            ];
            record = [
              "flake.safix.sopsFile.mappings.a names /srv/billing/secrets.yaml#safix-sync-state/a, and that key is the one safix keeps a two-way mapping's last agreement under"
            ];
            dotenvRecord = [
              "flake.safix.sopsFile.mappings.a names app.env#SAFIX_SYNC_STATE_A, and that key is the one safix keeps a two-way mapping's last agreement under"
            ];
          };
          ageDotenv = {
            sound = [ ];
            pullWithoutRecipients = [ ];
            writesWithoutRecipients =
              map
                (
                  mode:
                  "flake.safix.ageDotenv.mappings.a is ${mode} for 'team#TOKEN', which writes the file, and flake.safix.ageDotenv.files.team.allRecipientsAfterWrite does not say who it is encrypted to afterwards"
                )
                [
                  "safix-to-age-dotenv"
                  "two-way"
                  "backup"
                ];
            undeclaredFile = [
              "flake.safix.ageDotenv.mappings.a is age-dotenv-to-safix for 'team#TOKEN', which names a file flake.safix.ageDotenv.files does not declare"
            ];
            badKey = [
              "flake.safix.ageDotenv.mappings.a names 'team#a-b', which is not a name every dotenv reader accepts"
            ];
            mixed = [
              "flake.safix.ageDotenv.files.team.allRecipientsAfterWrite mixes post-quantum (age1pq1, age1tagpq1) and classic recipients, which age refuses to encrypt one file to"
            ];
            twoNames = [
              "flake.safix.ageDotenv.files again and team both name deploy/team.env.age"
            ];
          };
          passTree = {
            sound = [ ];
            option = [
              "flake.safix.gopass.mappings.a names '-c', which begins with '-', which gopass reads as an option"
            ];
            folder = [
              "flake.safix.passage.mappings.a names 'team/', which begins or ends with '/', so it names no entry"
            ];
            outside = [
              "flake.safix.passage.mappings.a names 'team/../../web', which has a part that names no folder of the store"
            ];
            record = [
              "flake.safix.gopass.mappings.a names team/web.safix-sync-state, and an entry whose path ends in '.safix-sync-state' is where safix records a two-way mapping's last agreement"
            ];
          };
          ejson = {
            sound = [ ];
            writes =
              map
                (
                  mode:
                  "flake.safix.ejson.mappings.a is ${mode}, which an EJSON file cannot honour, because ejson encrypts only what a file already holds in the clear, so there is no way in that keeps the value off the disk"
                )
                [
                  "safix-to-ejson"
                  "two-way"
                  "backup"
                ];
            readable = [
              "flake.safix.ejson.mappings.a names 'app.ejson#api/_note', which is a key ejson leaves readable, because its name begins with '_'"
            ];
          };
          kubernetes = {
            sound = [ ];
            noContext = [
              "flake.safix.kubernetes.context is not set, and safix never writes to whichever context happens to be current"
            ];
            badName = [
              "flake.safix.kubernetes.mappings.a names 'app/Web#token', which is a Secret name Kubernetes does not accept"
            ];
            badKey = [
              "flake.safix.kubernetes.mappings.a names 'app/web#a/b', which is a key a Secret cannot hold"
            ];
            record = [
              "flake.safix.kubernetes.mappings.a names app/web.safix-sync-state#token, and a Secret whose name ends in '.safix-sync-state' is where safix records a two-way mapping's last agreement"
            ];
          };
          macosKeychain = {
            sound = [ ];
            lineBreak = [
              "flake.safix.macosKeychain.mappings.a names 'service=web account=a\nb', which holds a line break, which ends the command security reads"
            ];
            record = [
              "flake.safix.macosKeychain.mappings.a names service=web.safix-sync-state account=alice, and an item whose service ends in '.safix-sync-state' is where safix records a two-way mapping's last agreement"
            ];
          };
          setec = {
            sound = [ ];
            noServer = [
              "flake.safix.setec.server is not an https:// URL, and a value would cross to it in the clear or not at all"
            ];
            clear = [
              "flake.safix.setec.server is not an https:// URL, and a value would cross to it in the clear or not at all"
            ];
            flag = [
              "flake.safix.setec.mappings.a names '-json', which begins with '-', which setec reads as a flag"
            ];
            record = [
              "flake.safix.setec.mappings.a names prod/token.safix-sync-state, and a secret whose name ends in '.safix-sync-state' is where safix records a two-way mapping's last agreement"
            ];
          };
          openbao = {
            sound = [ ];
            folder = [
              "flake.safix.openbao.mappings.a names 'apps/#value', which begins or ends with '/', so it names a folder rather than a secret"
            ];
            key = [
              "flake.safix.openbao.mappings.a names 'apps/db#a=b', which has '=' in its key, which the client reads as the end of the key"
            ];
            record = [
              "flake.safix.openbao.mappings.a names apps/db.safix-sync-state#value, and a path ending in '.safix-sync-state' is where safix keeps a two-way mapping's last agreement"
            ];
          };
          aws = {
            sound = [ ];
            suffix = [
              "flake.safix.awsSecretsManager.mappings.a names 'app/db-abc123', which ends in a hyphen and six characters, which Secrets Manager reads as the random suffix of a full ARN and may resolve to another secret"
            ];
            relative = [
              "flake.safix.awsParameterStore.mappings.a names 'app/db', which holds '/' without beginning with one, which Parameter Store refuses for a hierarchical name"
            ];
            record = [
              "flake.safix.awsParameterStore.mappings.a names /app/db.safix-sync-state, and a name ending in '.safix-sync-state' is where safix keeps a two-way mapping's last agreement"
            ];
          };
          configStores = {
            sound = [ ];
            noConfig = [
              "flake.safix.doppler.config is not set, and safix reaches Doppler only where the declaration says"
            ];
            folder = [
              "flake.safix.infisical.path is 'backend/', which does not match /|(/[A-Za-z0-9_-]+)+"
            ];
            reserved = [
              "flake.safix.doppler.mappings.a names 'DOPPLER_CONFIG', which is a name Doppler reserves"
            ];
            record = [
              "flake.safix.infisical.mappings.a names DB_PASSWORD_SAFIX_SYNC_STATE, and a name ending in '_SAFIX_SYNC_STATE' is where safix keeps a two-way mapping's last agreement"
            ];
          };
        };
      };
    };
}
