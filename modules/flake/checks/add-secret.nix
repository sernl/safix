{ pkgs, safix }:
pkgs.runCommand "safix-add-nix"
  {
    nativeBuildInputs = [
      pkgs.git
      pkgs.nix
      pkgs.age
      pkgs.sops
      safix
    ];
    env.NIX_CONFIG = "experimental-features = nix-command flakes";
  }
  ''
    set -eu -o pipefail
    export HOME="$PWD"
    export SAFIX_AGE_KEY_FILE="$PWD/identity"
    export SOPS_AGE_KEY_FILE="$SAFIX_AGE_KEY_FILE"
    age-keygen -o "$SAFIX_AGE_KEY_FILE"
    recipient=$(age-keygen -y "$SAFIX_AGE_KEY_FILE")
    machine=$(age-keygen 2>/dev/null | age-keygen -y)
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
    safix add alice token --type hex --option bytes=12 --machine web --rotation weekly --description 'for "web"'
    test "$(git rev-parse HEAD^)" = "$before"
    test "$(safix get alice token | wc -c)" = 24
    git diff --exit-code "$before" -- entry.nix machines.nix
    git diff "$before" -- people.nix | grep -q '^+.*generator.type'
    git show "$before":people.nix | diff - <(grep -v 'flake.safix.users."alice"\|flake.safix.delivery' people.nix)
    head -c 16 /dev/urandom | base64 | tr -d '\n' | safix add alice supplied
    test "$(safix get alice supplied | wc -c)" = 24
    safix add alice identity --type age_identity --public recipient
    safix get alice identity | age-keygen -y | grep -q '^age1'
    if safix add alice missing --machine unknown --no-value; then exit 1; fi
    test -z "$(git status --porcelain)"
    touch "$out"
  ''
