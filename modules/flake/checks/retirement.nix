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
      profile =
        text:
        (inputs.home-manager.lib.homeManagerConfiguration {
          inherit pkgs;
          modules = [
            config.flake.homeModules.default
            {
              home.username = "alice";
              home.homeDirectory = "/home/alice";
              home.stateVersion = "25.05";
              safix.installer.package = self'.packages.safix;
              safix.templates = lib.optionalAttrs (text != null) (templates "%r" text);
            }
          ];
        }).activationPackage;
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-retirement-vm = pkgs.testers.runNixOSTest {
          name = "safix-retirement-vm";
          nodes.machine = {
            virtualisation.additionalPaths = map profile [
              "first"
              "second"
              null
            ];
            imports = [ config.flake.nixosModules.safix ];
            virtualisation.writableStore = true;
            nix.settings.substituters = lib.mkForce [ ];
            users.users.alice.isNormalUser = true;
            safix = {
              templates = templates "/run/keys" "first";
              installer.package = self'.packages.safix;
              installer.useSystemdActivation = false;
              identity.deriveHostKeys = false;
            };
            systemd.services.reader = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
              };
              script = "test -e /run/keys/linked";
              preStop = "test -e /run/keys/copied && touch /run/stopped-before-retirement";
            };
            specialisation.changed.configuration = {
              safix.installer.useSystemdActivation = lib.mkForce true;
              safix.templates = lib.mkForce (templates "/run/keys" "second");
            };
            specialisation.off.configuration = {
              safix.enable = lib.mkForce false;
              systemd.services.reader.enable = false;
            };
          };
          testScript = ''
            machine.start()
            machine.wait_for_unit("multi-user.target")
            machine.succeed("systemctl is-active safix-cleanup.service reader.service")
            machine.power_off()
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

            def disable():
                machine.succeed("mv /run/keys/replaced /run/keys/moved && cp /run/identity /run/keys/replaced")
                switch("/specialisation/off")
                machine.succeed("test -f /run/stopped-before-retirement && test -f /run/identity && test -f /run/keys/replaced")
                machine.succeed("test ! -L /run/keys/linked && test ! -L /run/safix && test ! -e /run/safix.d && test ! -e /run/keys/copied")
                machine.succeed("rm /run/keys/replaced /run/keys/moved /run/stopped-before-retirement")

            switch("/specialisation/changed")
            machine.succeed("test $(cat /run/keys/linked) = second && test $(readlink /run/safix) = /run/safix.d/2")
            disable()
            switch("")
            switch("/specialisation/changed")
            switch("")
            machine.succeed("test $(cat /run/keys/linked) = first && test $(readlink /run/safix) = /run/safix.d/3")
            disable()

            uid = machine.succeed("id -u alice").strip()
            runtime = f"/run/user/{uid}"
            machine.succeed("loginctl enable-linger alice")
            machine.wait_for_unit(f"user@{uid}.service")
            user = f"runuser -u alice -- env HOME=/home/alice USER=alice XDG_RUNTIME_DIR={runtime} DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus VERBOSE=1"
            machine.succeed(user + " ${profile "first"}/activate >&2")
            machine.wait_until_succeeds(user + " systemctl --user is-active safix-cleanup.service")
            machine.succeed(user + " ${profile "second"}/activate >&2")
            machine.wait_until_succeeds(f"test $(cat {runtime}/linked) = second")
            machine.succeed(user + " ${profile null}/activate >&2")
            machine.wait_until_succeeds(f"test ! -L {runtime}/linked && test ! -e {runtime}/copied && test ! -L {runtime}/safix && test ! -e {runtime}/safix.d", timeout=15)
            machine.succeed(user + " ${profile "first"}/activate >&2")
            machine.wait_until_succeeds(user + " systemctl --user is-active safix.service")
            machine.succeed(f"test -L {runtime}/linked && test -e {runtime}/copied")
            machine.succeed(user + " ${self'.packages.safix}/bin/safix install --retire --user")
            machine.succeed(f"test ! -L {runtime}/linked && test ! -e {runtime}/copied && test ! -e {runtime}/safix.d")
          '';
        };
      };
    };
}
