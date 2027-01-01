{
  config,
  inputs,
  lib,
  ...
}:
{
  perSystem =
    { pkgs, self', ... }:
    let
      templates = root: text: {
        application.content = text;
        linked = {
          content = text;
          path = "${root}/linked";
        };
        copied = {
          content = text;
          delivery = "copy";
          path = "${root}/copied";
        };
        replaced = {
          content = text;
          delivery = "copy";
          path = "${root}/replaced";
        };
      };
      updated = pkgs.symlinkJoin {
        name = "safix-updated";
        paths = [ self'.packages.safix ];
      };
      profiles = [
        "first"
        "second"
        "unrelated"
        "empty"
        "disabled"
        "removed"
      ];
      profile =
        name:
        (inputs.home-manager.lib.homeManagerConfiguration {
          inherit pkgs;
          modules = [
            (
              {
                imports = lib.optional (name != "removed") config.flake.homeModules.default;
              }
              // lib.optionalAttrs (name != "removed") {
                safix = {
                  enable = name != "disabled";
                  installer.package = if name == "second" then updated else self'.packages.safix;
                  installer.keepGenerations = 0;
                  templates = lib.optionalAttrs (name != "empty") (
                    templates "%r" (if name == "second" then "second" else "first")
                  );
                };
              }
            )
            {
              home.username = "alice";
              home.homeDirectory = "/home/alice";
              home.stateVersion = "25.05";
              home.sessionVariables = lib.optionalAttrs (name == "unrelated") { EDITOR = "vi"; };
              systemd.user.services =
                lib.optionalAttrs
                  (lib.elem name [
                    "first"
                    "second"
                    "unrelated"
                  ])
                  {
                    reader = {
                      Service = {
                        Type = "oneshot";
                        RemainAfterExit = true;
                        ExecStart = "${pkgs.coreutils}/bin/true";
                        ExecStop = toString (
                          pkgs.writeShellScript "reader-stop" ''
                            ${pkgs.coreutils}/bin/sleep 3
                            test -e "$XDG_RUNTIME_DIR/copied" && : >"$XDG_RUNTIME_DIR/stopped-before-retirement"
                          ''
                        );
                      };
                      Install.WantedBy = [ "default.target" ];
                    };
                  };
            }
          ];
        }).activationPackage;
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-retirement-vm = pkgs.testers.runNixOSTest {
          name = "safix-retirement-vm";
          nodes.machine = {
            virtualisation.additionalPaths = map profile profiles;
            imports = [
              {
                key = "configured-safix";
                imports = [ config.flake.nixosModules.safix ];
                config.safix = {
                  templates = templates "/run/keys" "first";
                  installer.package = self'.packages.safix;
                  installer.useSystemdActivation = false;
                  identity.deriveHostKeys = false;
                };
              }
            ];
            virtualisation.writableStore = true;
            virtualisation.writableStoreUseTmpfs = false;
            nix.settings.substituters = lib.mkForce [ ];
            users.users.alice.isNormalUser = true;
            systemd.services.reader = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
              };
              script = "test -e /run/keys/linked";
              # Long enough for a cleanup that does not wait to finish first.
              preStop = "sleep 3; test -e /run/keys/copied && touch /run/stopped-before-retirement";
            };
            specialisation.changed.configuration = {
              safix.installer.package = lib.mkForce updated;
              safix.installer.useSystemdActivation = lib.mkForce true;
              safix.templates = lib.mkForce (templates "/run/keys" "second");
            };
            specialisation.off.configuration = {
              safix.enable = lib.mkForce false;
              systemd.services.reader.enable = false;
            };
            specialisation.unrelated.configuration.environment.variables.EDITOR = lib.mkForce "vi";
            specialisation.removed.configuration = {
              disabledModules = [ { key = "configured-safix"; } ];
              systemd.services.reader.enable = false;
            };
          };
          testScript = ''
            machine.start()
            machine.wait_for_unit("multi-user.target")
            machine.succeed("systemctl is-active safix-cleanup.service", "systemctl is-active reader.service")
            machine.shutdown()
            machine.start()
            machine.wait_for_unit("multi-user.target")
            journal = machine.succeed("journalctl -b -1 --no-pager -o cat _PID=1")
            assert "Reached target System Shutdown" in journal
            assert "Stopping Retire safix stores" not in journal
            assert "ordering cycle" not in journal
            machine.succeed("test $(cat /run/keys/copied) = first && touch /run/identity")
            base = machine.succeed("readlink -f /run/current-system").strip()

            def switch(path):
                machine.succeed(f"{base}{path}/bin/switch-to-configuration test >&2", timeout=90)

            def disable(target):
                machine.succeed("mv /run/keys/replaced /run/keys/moved && cp /run/identity /run/keys/replaced")
                switch("/specialisation/" + target)
                machine.succeed("test -f /run/stopped-before-retirement && test -f /run/identity && test -f /run/keys/replaced")
                machine.succeed("test ! -L /run/keys/linked && test ! -L /run/safix && test ! -e /run/safix.d && test ! -e /run/keys/copied")
                machine.succeed("rm /run/keys/replaced /run/keys/moved /run/stopped-before-retirement")

            switch("/specialisation/changed")
            machine.succeed("test $(cat /run/keys/linked) = second && test $(readlink /run/safix) = /run/safix.d/2")
            disable("off")
            switch("")
            switch("/specialisation/changed")
            switch("")
            machine.succeed("test $(cat /run/keys/linked) = first && test $(readlink /run/safix) = /run/safix.d/3")
            switch("/specialisation/unrelated")
            machine.succeed("test $(readlink /run/safix) = /run/safix.d/4")
            disable("removed")

            uid = machine.succeed("id -u alice").strip()
            runtime = f"/run/user/{uid}"
            machine.succeed("loginctl enable-linger alice")
            machine.wait_for_unit(f"user@{uid}.service")
            user = f"runuser -u alice -- env HOME=/home/alice USER=alice XDG_RUNTIME_DIR={runtime} DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus VERBOSE=1"
            def activate(name):
                path = ${builtins.toJSON (lib.genAttrs profiles (name: toString (profile name)))}[name]
                machine.succeed(user + f" {path}/activate >&2")

            def active():
                for unit in ("safix-cleanup.service", "safix.service", "reader.service"):
                    machine.wait_until_succeeds(user + f" systemctl --user is-active {unit}", timeout=30)
                machine.succeed(f"test $(cat {runtime}/linked) = first && test -e {runtime}/copied")

            activate("first")
            active()
            machine.shutdown()
            machine.start()
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit(f"user@{uid}.service")
            active()
            original = machine.succeed(f"readlink {runtime}/safix").strip()
            activate("second")
            machine.wait_until_succeeds(f"test $(cat {runtime}/linked) = second", timeout=30)
            machine.succeed(f"test $(cat {original}/linked) = first")
            activate("first")
            active()
            activate("unrelated")
            active()
            machine.succeed(f"test -d {original}")
            for target in ("disabled", "empty", "removed"):
                activate(target)
                machine.wait_until_succeeds(f"test ! -L {runtime}/linked && test ! -e {runtime}/copied && test ! -L {runtime}/safix && test ! -e {runtime}/safix.d", timeout=15)
                machine.succeed(f"rm {runtime}/stopped-before-retirement")
                activate("first")
                active()
            machine.succeed(f"test -L {runtime}/linked && test -e {runtime}/copied")
            machine.succeed(user + " ${self'.packages.safix}/bin/safix install --retire --user")
            machine.succeed(f"test ! -L {runtime}/linked && test ! -e {runtime}/copied && test ! -e {runtime}/safix.d")
          '';
        };
      };
    };
}
