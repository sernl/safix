# Real activation under legacy users, systemd-sysusers and userborn. The identity
# is provisioned on the first boot; the rotated profile must install a password
# before creating a new account. A fourth node keeps its identity on a mount
# needed for boot and reboots, so shutdown ordering is observed as well. A fifth
# asks for a tmpfs store, which must be its own noswap mount. All keys and
# values below are disposable fixtures.
#
# The nodes boot together, then run one at a time and are powered off when
# done, so a loaded host shares its cores among fewer guests. Every wait has a
# bound well below the global one, and a failed step names its node, logs its
# jobs, failed units and safix journal, and so reads from the last lines of a
# build log.
{ config, lib, ... }:
{
  perSystem =
    { pkgs, self', ... }:
    let
      passwordHash = "$6$safix-vm$VHlET0mnTccqPLIVZZEB4kFdjuWnAqGqoeradXAWoDVEPJikXUJW43ob9lq3F/.yB.DHSn2eyt/dcWSY1Zsep.";
      fixture =
        pkgs.runCommand "safix-vm-fixture"
          {
            nativeBuildInputs = [
              pkgs.age
              pkgs.sops
            ];
          }
          ''
            mkdir -p $out
            export HOME="$TMPDIR"
            age-keygen -pq=false -o $out/identity.txt 2>/dev/null
            recipient=$(age-keygen -y $out/identity.txt)
            printf 'shared-token: first-shared\nprivate-token: first-private\n' > first.yaml
            printf 'shared-token: first-shared\nprivate-token: second-private\naccount-password: %s\n' ${lib.escapeShellArg passwordHash} > second.yaml
            sops encrypt --age "$recipient" first.yaml > $out/first.yaml
            sops encrypt --age "$recipient" second.yaml > $out/second.yaml
          '';
      keyDirectory = pkgs.runCommand "safix-vm-key-dir" { } ''
        install -D -m 444 ${fixture}/identity.txt $out/identity.txt
      '';
      projectionFor = document: {
        violations = [ ];
        materialize = _args: _cfg: {
          shared-token = {
            key = "shared-token";
            mode = "0400";
            sopsFile = document;
          };
          private-token = {
            key = "private-token";
            mode = "0440";
            owner = "observer";
            group = "observers";
            sopsFile = document;
            restartUnits = [ "safix-observer.service" ];
          };
        };
      };
      # A stand-in installer that never finishes, for drilling the bound of
      # safix.installer.timeout.
      hungInstaller = pkgs.writeShellScriptBin "safix" ''
        if [ "''${1:-}" = install ]; then
          exec ${pkgs.coreutils}/bin/sleep infinity
        fi
        exec ${self'.packages.safix}/bin/safix "$@"
      '';
      recordUserTemplate =
        name:
        pkgs.writeShellScript "safix-user-${name}" ''
          ${pkgs.coreutils}/bin/cat "$XDG_RUNTIME_DIR/safix-hook/config" >> "$XDG_RUNTIME_DIR/${name}"
        '';
      machineFor = document: {
        imports = [ config.flake.nixosModules.safix ];
        users.groups.observers = { };
        users.users.observer = {
          isSystemUser = true;
          group = "observers";
          home = "/var/lib/safix-observer";
          createHome = true;
        };
        systemd.services.safix-observer = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = pkgs.writeShellScript "safix-observer-start" ''
              echo started >> /var/lib/safix-observer-starts
            '';
          };
        };
        systemd.user.services.safix-user-observer.serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = recordUserTemplate "restart-observed";
          ExecReload = recordUserTemplate "unexpected-reload";
        };
        systemd.user.services.safix-user-reload.serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/true";
          ExecReload = recordUserTemplate "reload-observed";
        };
        systemd.tmpfiles.rules = [ "f /var/lib/safix-observer-starts 0644 root root - " ];
        # Default dependencies and no edge to safix: the secret is there at
        # start only because the installer runs before sysinit.target.
        systemd.services.safix-consumer = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = "test -e /run/safix/shared-token";
        };
        safix = {
          lib = projectionFor document;
          user = "alice";
          hostname = "vm";
          identity.keyFile = "/etc/safix-identity.txt";
          templates.application = {
            content = "token=<safix:private-token>\n";
            mode = "0400";
            owner = "observer";
            group = "observers";
          };
          installer = {
            package = self'.packages.safix;
            validate = true;
            keepGenerations = 1;
          };
        };
        environment.etc."safix-identity.txt" = {
          source = "${fixture}/identity.txt";
          mode = "0400";
        };
      };
      userManifest =
        document:
        pkgs.writeText "safix-user-hooks.json" (
          builtins.toJSON {
            version = 1;
            userMode = true;
            secretsMountPoint = "%r/safix-hook.d";
            symlinkPath = "%r/safix-hook";
            keepGenerations = 1;
            ageKeyFile = "/var/lib/safix-observer/user-identity";
            ageSshKeyPaths = [ ];
            gnupgHome = null;
            useTmpfs = true;
            logging = {
              keyImport = false;
              secretChanges = true;
            };
            manifestInputHash = null;
            secrets = [
              {
                name = "token";
                key = "private-token";
                sopsFile = document;
                format = "yaml";
                path = "%r/safix-hook/token";
                mode = "0400";
                uid = 0;
                gid = 0;
                reloadUnits = [ ];
                restartUnits = [ "safix-user-observer.service" ];
              }
            ];
            templates = [
              {
                name = "config";
                content = "token=<safix:token>\n";
                path = "%r/safix-hook/config";
                mode = "0400";
                uid = 0;
                gid = 0;
                restartUnits = [ ];
                reloadUnits = [
                  "safix-user-observer.service"
                  "safix-user-reload.service"
                ];
              }
            ];
          }
        );
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-vm = pkgs.testers.runNixOSTest {
          name = "safix-installer-vm";
          nodes =
            lib.genAttrs [ "machine" "systemdMachine" "userborn" ] (name: {
              imports = [ (machineFor "${fixture}/first.yaml") ];
              systemd.sysusers.enable = name == "systemdMachine";
              services.userborn.enable = name == "userborn";
              specialisation.rotated.configuration = { config, ... }: {
                safix.lib = lib.mkForce (projectionFor "${fixture}/second.yaml");
                safix.importedSecrets.account-password = {
                  sopsFile = "${fixture}/second.yaml";
                  key = "account-password";
                  neededFor = "users";
                };
                users.users.late-user = {
                  isNormalUser = name != "systemdMachine";
                  isSystemUser = name == "systemdMachine";
                  group = "observers";
                  hashedPasswordFile = config.safix.secrets.account-password.path;
                };
              };
              specialisation.hung = lib.mkIf (name == "systemdMachine") {
                configuration.safix.installer = {
                  package = lib.mkForce hungInstaller;
                  validationPackage = self'.packages.safix;
                  timeout = 5;
                };
              };
            })
            // {
              # The shape of sops-nix #962: userborn, an early entry, and the
              # identity on a mount needed for boot, which is stopped at
              # shutdown while the units that want it are still being stopped.
              # Drilled: RequiresMountsFor on the early unit, or a conflict
              # with shutdown.target on it, each turns the reboot red with a
              # stop-job ordering cycle through the key mount.
              userbornKeyMount =
                { config, ... }:
                {
                  imports = [ (machineFor "${fixture}/first.yaml") ];
                  services.userborn.enable = true;
                  users.mutableUsers = false;
                  virtualisation.fileSystems."/var/lib/safix-key" = {
                    device = "${keyDirectory}";
                    fsType = "none";
                    options = [ "bind" ];
                    neededForBoot = true;
                  };
                  safix.identity.keyFile = lib.mkForce "/var/lib/safix-key/identity.txt";
                  safix.lib = lib.mkForce (projectionFor "${fixture}/second.yaml");
                  safix.importedSecrets.account-password = {
                    sopsFile = "${fixture}/second.yaml";
                    key = "account-password";
                    neededFor = "users";
                  };
                  users.users.mounted-user = {
                    isNormalUser = true;
                    hashedPasswordFile = config.safix.secrets.account-password.path;
                  };
                };
              # A fresh /run/safix.d under NixOS's tmpfs /run is not a store.
              # Drilled: deciding from statfs, which names the containing
              # filesystem, mounts nothing here and turns this node red.
              tmpfsMachine = {
                imports = [ (machineFor "${fixture}/first.yaml") ];
                safix.installer.useTmpfs = true;
              };
            };
          # Measured: one to two minutes on an idle builder. The slowest steps
          # seen were on a laptop throttled to 200 MHz, where this sum stays
          # under twenty minutes.
          globalTimeout = 1800;
          testScript = ''
            import json
            import re
            import threading
            import time
            from contextlib import contextmanager
            from datetime import timedelta

            # Each above the slowest of its kind seen on the throttled laptop:
            # a boot of 242 s, a switch of 265 s, a power-off of 47 s and a
            # plain command of about a second. The driver also gives up on a
            # guest shell that has not appeared after five minutes.
            BOOT = timedelta(minutes=6)
            SWITCH = timedelta(minutes=5)
            POWER_OFF = timedelta(minutes=3)
            COMMAND = timedelta(minutes=2)
            # The bounded switch: a five-second installer bound, ten seconds
            # to SIGKILL, and a switch of 66 s on the throttled laptop.
            HUNG_SWITCH = timedelta(minutes=3)
            # What the driver side adds to a guest-side bound before it stops
            # waiting on a guest that no longer answers.
            SLACK = timedelta(seconds=30)


            class StepFailed(Exception):
                pass


            def within(limit, actions):
                """Run each named action in its own thread, waiting at most limit
                for all, and return their results by name. The driver bounds
                neither a VM start nor a read from a guest shell that stopped
                answering."""
                outcomes = {}

                def run(name, action):
                    try:
                        outcomes[name] = (action(), None)
                    except Exception as error:
                        outcomes[name] = (None, error)

                workers = [threading.Thread(target=run, args=item, daemon=True) for item in actions.items()]
                for worker in workers:
                    worker.start()
                deadline = time.monotonic() + limit.total_seconds()
                for worker in workers:
                    worker.join(max(0.0, deadline - time.monotonic()))
                stuck = [name for name in actions if name not in outcomes]
                if stuck:
                    raise TimeoutError(f"no result within {limit} from {', '.join(stuck)}")
                failed = {name: error for name, (_, error) in outcomes.items() if error is not None}
                if failed:
                    raise RuntimeError(f"failed: {failed!r}")
                return {name: result for name, (result, _) in outcomes.items()}


            class Guest:
                """The one way this script reaches a guest. Every command carries
                a bound inside the guest and, through within(), one on the
                driver's side for a guest that stops answering."""

                def __init__(self, machine):
                    self.machine = machine
                    self.name = machine.name

                def bounded(self, limit, label, action):
                    name = f"{self.name}: {label}"
                    return within(limit + SLACK, {name: action})[name]

                def execute(self, command, limit=COMMAND):
                    return self.bounded(limit, command, lambda: self.machine.execute(command, timeout=limit))

                def succeed(self, command, limit=COMMAND):
                    return self.bounded(limit, command, lambda: self.machine.succeed(command, timeout=limit))

                def fail(self, command, limit=COMMAND):
                    return self.bounded(limit, command, lambda: self.machine.fail(command, timeout=limit))

                def wait_for_unit(self, unit, limit=BOOT):
                    self.bounded(limit, f"wait for {unit}", lambda: self.machine.wait_for_unit(unit, timeout=limit))

                def wait_until_succeeds(self, command, limit=COMMAND):
                    self.bounded(limit, f"wait until {command}", lambda: self.machine.wait_until_succeeds(command, timeout=limit))

                def start(self):
                    self.bounded(BOOT, "start", self.machine.start)

                def power_off(self):
                    """machine.shutdown() waits without a bound for QEMU to exit."""
                    self.bounded(COMMAND, "poweroff", lambda: self.machine.execute("poweroff", check_return=False, check_output=False, timeout=COMMAND))
                    self.bounded(POWER_OFF, "power off", lambda: self.machine.wait_for_shutdown(timeout=POWER_OFF))

                def connected(self):
                    return self.machine.booted and self.machine.connected

                def qemu_state(self):
                    """Whether the VM process lives: a guest that stops answering
                    because QEMU was killed under it is not a guest-side hang."""
                    process = self.machine.process
                    if process is None:
                        return "QEMU not started"
                    code = process.poll()
                    return "QEMU running" if code is None else f"QEMU exited with status {code}"
            # End of Guest.


            # A call that reaches a machine other than through Guest carries no
            # bound of its own, so the script refuses to run with one.
            outside_guest = driver.tests.split("class Guest:", 1)[0] + driver.tests.split("# End of Guest.", 1)[1]
            direct = re.findall(
                r"(?:\b(?:machine|systemdMachine|userborn|tmpfsMachine|userbornKeyMount)|\.machine)"
                r"\.(?:succeed|fail|execute|wait_\w+|start|shutdown|crash|reboot|send_\w+)\("
                r"|\bstart_all\(",
                outside_guest,
            )
            assert not direct, f"a guest reached other than through Guest: {direct}"


            def diagnose(g):
                status, report = g.execute(
                    "systemctl list-jobs --no-pager; systemctl --failed --no-pager;"
                    " journalctl -b --no-pager -o short-monotonic -u 'safix-*'"
                    " -u userborn.service -u systemd-sysusers.service -u 'user@*'"
                    " | tail -n 200"
                )
                g.machine.log(f"diagnosis (exit {status}):\n{report}")


            @contextmanager
            def step(g, name):
                try:
                    yield
                except Exception as error:
                    if g.connected():
                        try:
                            diagnose(g)
                        except Exception as failure:
                            g.machine.log(f"diagnosis failed: {failure!r}")
                    raise StepFailed(f"{g.name}: {name}: {error!r}; {g.qemu_state()}") from error


            def store_mount(g, mount_point):
                """The topmost mountinfo entry at mount_point: (type, super options).

                Field 5 is the mount point, compared undecoded: the mount points
                here carry no character the kernel escapes."""
                found = None
                for line in g.succeed("cat /proc/self/mountinfo").splitlines():
                    fields = line.split(" ")
                    after = fields[fields.index("-") + 1:]
                    if fields[4] == mount_point:
                        found = (after[0], after[2].split(","))
                assert found is not None, f"{mount_point} is not its own mount"
                return found


            def first_boot(g):
                g.succeed("systemctl is-active safix-consumer.service")
                if g.name in ["systemdMachine", "userborn"]:
                    after = g.succeed("systemctl show -p After --value sysinit.target")
                    assert "safix-install-secrets.service" in after.split(), f"sysinit.target is not ordered after the installer: {after}"
                    before = g.succeed("systemctl show -p Before --value safix-install-secrets.service")
                    assert "shutdown.target" in before.split(), f"the installer is not ordered before shutdown.target: {before}"
                    conflicts = g.succeed("systemctl show -p Conflicts --value safix-install-secrets.service")
                    assert "shutdown.target" in conflicts.split(), f"the installer does not conflict with shutdown.target: {conflicts}"
                assert g.succeed("readlink /run/safix").strip() == "/run/safix.d/1"
                assert store_mount(g, "/run/safix.d")[0] == "ramfs", "the default store is not its own ramfs mount"
                assert g.succeed("cat /run/safix/shared-token") == "first-shared"
                report = json.loads(g.succeed("${self'.packages.safix}/bin/safix host status --json"))
                assert report["machine"] == "vm"
                assert report["lastAttempt"]["result"] == "succeeded"
                document = "${fixture}/first.yaml"
                digest = g.succeed(f"sha256sum {document}").split()[0]
                assert report["installation"]["entries"] == {document: digest}
                receipt = report["installation"]["evidence"][document]
                assert any(action["unit"] == "safix-observer.service" and action["result"] == "succeeded" for action in receipt["actions"]), receipt
                assert g.succeed("cat /run/safix/private-token") == "first-private"
                assert g.succeed("cat /run/safix/application") == "token=first-private\n"
                assert g.succeed("stat -c %a /run/safix/shared-token").strip() == "400"
                assert g.succeed("stat -c %a /run/safix/private-token").strip() == "440"
                assert g.succeed("stat -c %U:%G /run/safix/shared-token").strip() == "root:root"
                assert g.succeed("stat -c %U:%G /run/safix/private-token").strip() == "observer:observers"
                g.fail("getent passwd late-user")
                return receipt["since"]


            def dry_activate(g):
                g.succeed("/run/current-system/specialisation/rotated/bin/switch-to-configuration dry-activate >&2", limit=SWITCH)
                assert g.succeed("readlink /run/safix").strip() == "/run/safix.d/1"
                assert g.succeed("cat /run/safix/private-token") == "first-private"
                assert g.succeed("cat /run/safix/application") == "token=first-private\n"
                g.fail("getent passwd late-user")


            def rotated_values(g):
                assert g.succeed("readlink /run/safix").strip() == "/run/safix.d/2"
                assert g.succeed("cat /run/safix/private-token") == "second-private"
                assert g.succeed("cat /run/safix/shared-token") == "first-shared"
                assert g.succeed("cat /run/safix/application") == "token=second-private\n"


            def switch(g):
                starts_before = g.succeed("wc -l < /var/lib/safix-observer-starts").strip()
                g.succeed("/run/current-system/specialisation/rotated/bin/switch-to-configuration test >&2", limit=SWITCH)
                rotated_values(g)
                assert g.succeed("getent shadow late-user").split(":")[1] == ${builtins.toJSON passwordHash}
                assert g.succeed("stat -c %U:%G:%a /run/safix-for-users/account-password").strip() == "root:root:400"
                g.fail("test -e /run/safix/account-password")
                assert g.succeed("find /run/safix.d -mindepth 1 -maxdepth 1 -type d | wc -l").strip() == "1"
                starts_after = g.succeed("wc -l < /var/lib/safix-observer-starts").strip()
                assert int(starts_after) > int(starts_before)


            # The specialisation `hung` runs a stand-in installer that never
            # finishes, under a five-second safix.installer.timeout.
            def hung_installation(g):
                status, _ = g.execute("/run/booted-system/specialisation/hung/bin/switch-to-configuration test >&2", limit=HUNG_SWITCH)
                assert status == 4, f"the switch to a hung installer exited {status}, not with the failed-unit status 4"
                assert g.succeed("systemctl show -p ExecMainStatus --value safix-install-secrets.service").strip() == "124"
                g.succeed("journalctl -b --no-pager -u safix-install-secrets.service | grep -F 'stopped after safix.installer.timeout (5 s)'")
                rotated_values(g)


            # Run the actual user service manager, not a systemctl stand-in. It
            # lingers only from here: a user manager present during a switch
            # adds the switch's user activation, which is not under test and,
            # on a loaded host, outlasts its D-Bus calls and fails the switch.
            def user_mode(g):
                uid = g.succeed("id -u observer").strip()
                runtime = f"/run/user/{uid}"
                g.succeed("loginctl enable-linger observer")
                g.wait_for_unit(f"user@{uid}.service")
                g.succeed("install -m600 -o observer -g observers /etc/safix-identity.txt /var/lib/safix-observer/user-identity")
                user = f"runuser -u observer -- env XDG_RUNTIME_DIR={runtime} DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus"
                install = user + " ${self'.packages.safix}/bin/safix install"
                g.succeed(install + " ${userManifest "${fixture}/first.yaml"}")
                g.succeed(user + " systemctl --user start safix-user-observer.service safix-user-reload.service")
                assert g.succeed(f"cat {runtime}/restart-observed") == "token=first-private\n"
                g.succeed(install + " --dry-run ${userManifest "${fixture}/second.yaml"}")
                assert g.succeed(f"cat {runtime}/safix-hook/config") == "token=first-private\n"
                assert g.succeed(f"cat {runtime}/restart-observed") == "token=first-private\n"
                g.fail(f"test -e {runtime}/reload-observed")
                g.succeed(install + " ${userManifest "${fixture}/second.yaml"}")
                g.wait_until_succeeds(f"test $(wc -l < {runtime}/restart-observed) -eq 2")
                g.wait_until_succeeds(f"test -e {runtime}/reload-observed")
                assert g.succeed(f"cat {runtime}/restart-observed") == "token=first-private\ntoken=second-private\n"
                assert g.succeed(f"cat {runtime}/reload-observed") == "token=second-private\n"
                g.fail(f"test -e {runtime}/unexpected-reload")


            guests = [Guest(m) for m in [machine, systemdMachine, userborn, tmpfsMachine, userbornKeyMount]]
            # Boots overlap; the sections then run one node at a time, each
            # node powered off when done so the rest share the host's cores.
            within(BOOT + SLACK, {g.name: g.start for g in guests})
            primary, systemd_users, userborn_users, tmpfs, key_mount = guests

            for g in [primary, systemd_users, userborn_users]:
                with step(g, "boot"):
                    g.wait_for_unit("multi-user.target")
                with step(g, "first boot"):
                    since = first_boot(g)
                if g is primary:
                    with step(g, "confirm the service after a managed reboot"):
                        g.power_off()
                        g.start()
                        g.wait_for_unit("multi-user.target")
                        assert first_boot(g) != since
                with step(g, "dry-activate the rotated profile"):
                    dry_activate(g)
                with step(g, "switch to the rotated profile"):
                    switch(g)
                if g is systemd_users:
                    with step(g, "a hung installation is stopped at its bound"):
                        hung_installation(g)
                    with step(g, "user-mode install"):
                        user_mode(g)
                with step(g, "power off"):
                    g.power_off()

            g = tmpfs
            with step(g, "boot"):
                g.wait_for_unit("multi-user.target")
            with step(g, "tmpfs store"):
                assert g.succeed("cat /run/safix/shared-token") == "first-shared"
                kind, options = store_mount(g, "/run/safix.d")
                assert kind == "tmpfs", f"the tmpfs store is a {kind} mount"
                assert "noswap" in options, f"the tmpfs store lacks noswap: {options}"
            with step(g, "power off"):
                g.power_off()

            # A reboot with the identity on a mount needed for boot: the
            # previous boot must have reached shutdown without an ordering cycle.
            # The shadow entry persists across boots, so the unit's own state
            # is what shows the early secret was installed on each boot.
            g = key_mount


            def mounted_user_password_set():
                g.succeed("systemctl is-active safix-install-users-secrets.service")
                g.succeed("test -e /run/safix-for-users/account-password")
                assert g.succeed("getent shadow mounted-user").split(":")[1] == ${builtins.toJSON passwordHash}


            with step(g, "boot"):
                g.wait_for_unit("multi-user.target")
            with step(g, "first boot"):
                mounted_user_password_set()
                after = g.succeed("systemctl show -p After --value safix-install-users-secrets.service")
                assert "var-lib-safix" in after, f"the early installer is not ordered after the key mount: {after}"
            with step(g, "reboot"):
                g.power_off()
                g.start()
                g.wait_for_unit("multi-user.target")
            with step(g, "second boot"):
                mounted_user_password_set()
                journal = g.succeed("journalctl -b -1 --no-pager -o cat _PID=1")
                assert "Reached target System Shutdown" in journal, "no clean shutdown in the previous boot"
                cycles = [line for line in journal.splitlines() if "ordering cycle" in line]
                assert not cycles, "\n".join(cycles)
            # Powered off within its bound, so the driver's own closing `sync`,
            # which has none, finds no machine to reach.
            with step(g, "power off"):
                g.power_off()
          '';
        };
      };
    };
}
