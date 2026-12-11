# Holds ../../../examples/tutorial/: the tree `docs/tutorials/first-secret.md`
# is written around, and every nix block of that document against it.
#
# ── what it evaluates ──
# `examples/tutorial/flake.nix` itself, as written: its `outputs` function is
# applied to stand-in inputs — this repository's own flake as `safix`, the
# pinned nixpkgs and home-manager as themselves — with `self` tied back to the
# result, which is what nix does for a real flake. Nothing is fetched, which
# is why this check can evaluate `flake.nix` where `./examples-quickstart.nix`
# reads its own as text. The rows read `safix.lib` off the flake
# output the command evaluates, and `config.safix.secrets` off the NixOS
# configuration and the home-manager user nested in it, each of which reaches
# the declarations through `safix.flake = inputs.self` rather than a second
# `mkVault` call.
#
# ── the root ──
# The tutorial binds `root = ./.`, and a resolved `sopsFile` is a path under
# it that this repository does not commit. `toString` names such a path
# without reading it, so the rows compare it with the example root stripped,
# which is the repository-relative string the reader sees.
#
# ── what a build would refuse ──
# `hosts/web.nix` is the part the tutorial adds to a host and names no file
# system and no boot loader, which a real host's hardware configuration
# supplies; `standIn` is those two and nothing a module of the example asserts
# about. NixOS consults `config.assertions` only when a system is built, so a
# host whose service misses a required setting still evaluates.
# `systemAssertions` reads them at evaluation and is compared with `[ ]`;
# home-manager's NixOS module folds alice's profile assertions into the same
# list. Removing `secret_key` from `hosts/web.nix` reddens that row with
# grafana's own message. Observed.
{
  inputs,
  lib,
  ...
}:
let
  tutorialRoot = ../../../examples/tutorial;

  tutorialFlake = import (tutorialRoot + "/flake.nix");

  outputs = tutorialFlake.outputs {
    self = outputs;
    safix = inputs.self;
    inherit (inputs) nixpkgs home-manager;
  };

  relative = path: lib.removePrefix (toString tutorialRoot) (toString path);

  standIn = {
    fileSystems."/" = {
      device = "/dev/disk/by-label/nixos";
      fsType = "ext4";
    };
    boot.loader.grub.devices = [ "nodev" ];
  };

  failingAssertions =
    config: map (entry: entry.message) (lib.filter (entry: !entry.assertion) config.assertions);

  systemProfile = (outputs.nixosConfigurations.web.extendModules { modules = [ standIn ]; }).config;
  homeProfile = systemProfile.home-manager.users.alice;

  entryFields =
    secrets:
    lib.mapAttrs (
      _name: entry:
      lib.getAttrs [
        "key"
        "path"
        "mode"
        "owner"
        "group"
        "format"
        "restartUnits"
      ] entry
      // {
        sopsFile = relative entry.sopsFile;
      }
    ) secrets;

  rows = {
    placement = lib.getAttrs [
      "file"
      "key"
      "origin"
      "owner"
      "rotation"
    ] outputs.safix.lib.placements.alice."grafana-admin-password";

    systemSecrets = entryFields systemProfile.safix.secrets;

    service = {
      inherit (systemProfile.systemd.services.grafana.serviceConfig) LoadCredential;
      adminPassword = systemProfile.services.grafana.settings.security.admin_password;
      secretKey = systemProfile.services.grafana.settings.security.secret_key;
    };

    systemAssertions = failingAssertions systemProfile;

    homeSecrets = lib.mapAttrs (
      _name: entry:
      lib.getAttrs [
        "key"
        "path"
      ] entry
      // {
        sopsFile = relative entry.sopsFile;
      }
    ) homeProfile.safix.secrets;

    homeHostname = homeProfile.safix.hostname;
  };

  expected = {
    placement = {
      file = "secrets/safix/shared/alice,web/secrets.yaml";
      key = "grafana-admin-password";
      origin = "private";
      owner = "alice";
      rotation = {
        policy = "quarterly";
        everySeconds = 7776000;
      };
    };

    systemSecrets."grafana-admin-password" = {
      key = "grafana-admin-password";
      path = "/run/safix/grafana-admin-password";
      mode = "0400";
      owner = null;
      group = null;
      format = "yaml";
      restartUnits = [ ];
      sopsFile = "/secrets/safix/shared/alice,web/secrets.yaml";
    };

    systemSecrets."grafana-secret-key" = {
      key = "grafana-secret-key";
      path = "/run/safix/grafana-secret-key";
      mode = "0400";
      owner = null;
      group = null;
      format = "yaml";
      restartUnits = [ ];
      sopsFile = "/secrets/safix/shared/alice,web/secrets.yaml";
    };

    service = {
      LoadCredential = [
        "admin-password:/run/safix/grafana-admin-password"
        "secret-key:/run/safix/grafana-secret-key"
      ];
      adminPassword = "$__file{/run/credentials/grafana.service/admin-password}";
      secretKey = "$__file{/run/credentials/grafana.service/secret-key}";
    };

    systemAssertions = [ ];

    homeSecrets."grafana-admin-password" = {
      key = "grafana-admin-password";
      path = "%r/safix/grafana-admin-password";
      sopsFile = "/secrets/safix/shared/alice,web/secrets.yaml";
    };

    homeSecrets."grafana-secret-key" = {
      key = "grafana-secret-key";
      path = "%r/safix/grafana-secret-key";
      sopsFile = "/secrets/safix/shared/alice,web/secrets.yaml";
    };

    homeHostname = "web";
  };
in
{
  perSystem =
    { pkgs, ... }:
    {
      checks.safix-examples-tutorial = import ./mk-structural-check.nix pkgs {
        name = "examples-tutorial";
        actual = rows;
        inherit expected;
      };

      checks.safix-tutorial-snippets = import ./mk-snippets-check.nix pkgs {
        name = "tutorial-snippets";
        document = ../../../docs/tutorials/first-secret.md;
        documentName = "docs/tutorials/first-secret.md";
        examples = tutorialRoot;
        examplesName = "examples/tutorial";
        description = "every nix block of the first-secret tutorial matches the example file it names";
      };
    };
}
