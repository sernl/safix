{ pkgs, safix }:
let
  tools = [
    pkgs.git
    pkgs.nix
    pkgs.age
    pkgs.sops
    safix
  ];
  walk = pkgs.writeShellScript "safix-add" ''
    set -eu -o pipefail
    cd "$(mktemp -d)"
    export NIX_CONFIG="experimental-features = nix-command flakes"
    export HOME="$PWD"
    export SAFIX_AGE_KEY_FILE="$PWD/identity"
    export SOPS_AGE_KEY_FILE="$SAFIX_AGE_KEY_FILE"
    age-keygen -o "$SAFIX_AGE_KEY_FILE"
    recipient=$(age-keygen -y "$SAFIX_AGE_KEY_FILE")
    machine=$(age-keygen 2>/dev/null | age-keygen -y)
    bob=$(age-keygen 2>/dev/null | age-keygen -y)
    git init -q demo
    cd demo
    git config user.email alice@example.invalid
    git config user.name alice
    export SAFIX_ENTRY="$PWD/entry.nix"
    cat > entry.nix <<'EOF'
    let
      lib = import ${pkgs.path}/lib;
    in
    (lib.evalModules {
      modules = [
        ${../safix}
        { _module.args.self = ./.; }
        ./people.nix
        ./machines.nix
      ];
    }).config.flake
    EOF
    cat > people.nix <<EOF
    {
      # Keep this comment and the holder's declaration.
      flake.safix.users.alice.recipient = "$recipient";
      flake.safix.users.bob.recipient = "$bob";
    }
    EOF
    cat > machines.nix <<EOF
    {
      flake.safix.machines.web.recipient = "$machine";
      flake.safix.rotation.weekly.every = "7d";
    }
    EOF
    git add .
    git commit -qm declarations
    before=$(git rev-parse HEAD)
    safix add alice token --type hex --option bytes=12 --share-with bob --machine web --rotation weekly --expires 9999-12-31 --description 'for "web"'
    safix list alice > ../list
    grep -q 'expires 9999-12-31' ../list
    test "$(git rev-parse HEAD^)" = "$before"
    test "$(safix get alice token | wc -c)" = 24
    git diff --exit-code "$before" -- entry.nix machines.nix
    git diff "$before" -- people.nix | grep -q '^+.*generator.type'
    git show "$before":people.nix | diff - <(grep -v 'flake.safix.users."alice"\|flake.safix.delivery' people.nix)
    before=$(git rev-parse HEAD)
    safix rotate --yes alice token
    test "$(git rev-parse HEAD^)" = "$before"
    test "$(safix get alice token | wc -c)" = 24
    head -c 16 /dev/urandom | base64 | tr -d '\n' | safix add alice supplied --expires 2000-02-29
    if safix check > ../report 2>&1; then exit 1; fi
    grep -q 'expired on 2000-02-29 UTC' ../report
    before=$(git rev-parse HEAD)
    for date in tomorrow 2100-02-29; do
      if safix add alice invalid --expires "$date" --no-value; then exit 1; fi
      test "$(git rev-parse HEAD)" = "$before"
      test -z "$(git status --porcelain)"
    done
    test "$(safix get alice supplied | wc -c)" = 24
    safix add alice identity --type age_identity --public recipient
    safix get alice identity | age-keygen -y | grep -q '^age1'
    safix add alice later --no-value
    if safix add alice later --type hex; then exit 1; fi
    if safix add alice missing --machine unknown --no-value; then exit 1; fi
    if SAFIX_SOPS="$HOME/missing-sops" safix add alice missing </dev/null 2> ../reason; then exit 1; fi
    grep -q 'missing-sops' ../reason
    test -z "$(git status --porcelain)"

    shape() {
      local name=$1
      cat > people.nix
      git commit -qam "$name"
      local head=$(git rev-parse HEAD)
      safix add alice "1$name" --type hex --option bytes=12
      test "$(safix get alice "1$name" | wc -c)" = 24
      git show "$head":people.nix | diff - <(grep -vF 'users."alice".private."1'"$name"'"' people.nix)
      git diff --exit-code "$head" -- entry.nix machines.nix
      test -z "$(git status --porcelain)"
    }
    shape merge <<EOF
    { lib, ... }: {
      config = lib.mkMerge [
        {
          flake.safix = {
            users.alice.recipient = "$recipient";
          };
        }
        { flake.safix.users.bob.recipient = "$bob"; }
      ];
    }
    EOF
    shape let <<EOF
    let key = "$recipient"; in {
      flake.safix.users.bob.recipient = "$bob";
      flake.safix.users.alice.recipient = key;
    }
    EOF
    shape with <<EOF
    with builtins; {
      flake = {
        safix = {
          users.alice.recipient = toString "$recipient";
        };
      };
    }
    EOF

    for trap in comment string nested compact; do
      case "$trap" in
        comment) printf '/*\nsafix = {\n*/\n' ;;
        string) printf 'let text = "\nsafix = {\n"; in\n' ;;
        nested) printf 'let unrelated = {\n  safix = {\n  };\n}; in\n' ;;
        compact) : ;;
      esac > people.nix
      echo "{ flake.safix.users.alice.recipient = \"$recipient\"; }" >> people.nix
      git commit -qam "$trap"
      before=$(git rev-parse HEAD)
      if safix add alice 1token --no-value 2> ../reason; then exit 1; fi
      grep -F 'people.nix' ../reason
      grep -F 'flake.safix.users."alice".private."1token" = { };' ../reason
      test -z "$(git status --porcelain)"
      test "$before" = "$(git rev-parse HEAD)"
    done
  '';
in
{
  safix-add-nix = pkgs.runCommand "safix-add-nix" { nativeBuildInputs = tools; } ''
    ${walk}
    touch "$out"
  '';
}
// pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
  safix-add-vm = pkgs.testers.runNixOSTest {
    name = "safix-add-vm";
    nodes.machine = {
      environment.systemPackages = tools;
      virtualisation.memorySize = 2048;
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.succeed("${walk}")
    '';
  };
}
