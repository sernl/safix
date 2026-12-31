# The standalone command a release attaches for a machine without Nix, and the
# archive it is attached in.
#
# `packages.safix` is the command wrapped: its wrapper puts the pinned sops,
# age, git, gnupg, openssh, ssh-to-age and nix on `PATH` and names sops and age
# through `SAFIX_SOPS` and `SAFIX_AGE`. Every one of those is a store path, so
# that package means nothing on a machine without this store. The standalone
# command is the same crate built without the wrapper, and it finds those tools
# the way `cargo install` does: on `PATH`, or where `SAFIX_SOPS` and `SAFIX_AGE`
# say, which `safix check` reports.
#
# On linux it is linked statically against musl by the toolchain the pinned
# nixpkgs builds `pkgsStatic` with, so it runs on any linux kernel of its
# architecture with no loader and no shared library. On darwin there is no
# static libc, so it links the system's libraries and nothing in the store:
# `-dead_strip_dylibs` drops a library the link named and no symbol uses, which
# is what libiconv is to this command, and `allowedReferences` fails the build
# if any store path survives anyway.
#
# The compiler records a source path in every panic location. A workspace
# crate's path is already relative; a dependency's is its vendored copy in the
# store, which crane's fixup would blank to `/nix/store/eeee…` rather than
# remove. `--remap-path-prefix` rewrites the vendored directory to
# `/cargo/vendor` before anything is written, so the binary names no store path,
# blanked or not.
{ inputs, ... }:
{
  perSystem =
    {
      config,
      pkgs,
      lib,
      ...
    }:
    let
      version = (builtins.fromTOML (builtins.readFile ../../../Cargo.toml)).workspace.package.version;

      hostPkgs = if pkgs.stdenv.hostPlatform.isLinux then pkgs.pkgsStatic else pkgs;
      craneLib = inputs.crane.mkLib hostPkgs;
      target = hostPkgs.stdenv.hostPlatform.rust.rustcTarget;
      canRun = pkgs.stdenv.buildPlatform.canExecute hostPkgs.stdenv.hostPlatform;

      # The source `packages.safix` is built from, filter and all, so the two
      # cannot disagree about which files the command embeds.
      inherit (config.packages.safix) src;
      cargoVendorDir = craneLib.vendorCargoDeps { inherit src; };

      common = {
        pname = "safix-standalone";
        inherit version src cargoVendorDir;
        strictDeps = true;
        doCheck = false;
        cargoExtraArgs = "--locked --package safix --bin safix";
        RUSTFLAGS = lib.concatStringsSep " " (
          [ "--remap-path-prefix=${cargoVendorDir}=/cargo/vendor" ]
          ++ lib.optional hostPkgs.stdenv.hostPlatform.isDarwin "-C link-arg=-Wl,-dead_strip_dylibs"
        );
      };

      # The dependency build is an intermediate: its compressed `target`
      # directory legitimately names the vendored sources and crane's dummy
      # build script. Only the command carries `allowedReferences`, which crane
      # would otherwise pass down to this derivation too.
      cargoArtifacts = craneLib.buildDepsOnly common;

      standalone = craneLib.buildPackage (
        common
        // {
          inherit cargoArtifacts;
          allowedReferences = [ ];
          meta.mainProgram = "safix";
        }
      );

      completions = [
        {
          shell = "bash";
          file = "safix.bash";
        }
        {
          shell = "zsh";
          file = "_safix";
        }
        {
          shell = "fish";
          file = "safix.fish";
        }
        {
          shell = "nushell";
          file = "safix.nu";
        }
      ];

      stem = "safix-${version}-${target}";

      # One archive per target, byte-identical for one standalone binary: names
      # sorted, every timestamp the source date, owner and group zero, and gzip
      # told not to record a name or time of its own.
      archive =
        pkgs.runCommand stem
          {
            binary = "${standalone}/bin/safix";
            install = ./install.txt;
            licenseMit = ../../../LICENSE-MIT;
            licenseApache = ../../../LICENSE-APACHE;
            # `standalone` and `cargoArtifacts` are what compiling safix
            # produced; the release workflow asks the store whether each was
            # built on its own runner rather than substituted.
            passthru = {
              inherit
                stem
                target
                version
                standalone
                cargoArtifacts
                ;
            };
          }
          ''
            root="$PWD/${stem}"
            install -Dm755 "$binary" "$root/safix"
            install -Dm644 "$install" "$root/INSTALL"
            install -Dm644 "$licenseMit" "$root/LICENSE-MIT"
            install -Dm644 "$licenseApache" "$root/LICENSE-APACHE"
            ${lib.optionalString canRun (
              "mkdir \"$root/completions\"\n"
              + lib.concatMapStrings (c: ''
                "$root/safix" completions ${c.shell} > "$root/completions/${c.file}"
              '') completions
            )}
            mkdir -p "$out"
            tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
              --format=gnu -cf - -C "$PWD" ${stem} \
              | gzip -n -9 > "$out/${stem}.tar.gz"
          '';

      linux = import ./linux.nix { inherit pkgs archive; };

      # What a release archive has to be, asserted on the archive itself rather
      # than on the binary it was made from. Every platform: the archive holds
      # the command, both licences, the install note and, where the build could
      # run what it built, the four completion scripts the command prints; the
      # command inside reports the workspace version; and no byte of it names a
      # store path.
      archiveCheck =
        pkgs.runCommand "safix-release-archive"
          {
            inherit archive;
            nativeBuildInputs = [ pkgs.ripgrep ];
          }
          ''
            fail() { echo "$*" >&2; exit 1; }
            tar -xzf "$archive/${stem}.tar.gz"
            root="${stem}"
            for member in safix INSTALL LICENSE-MIT LICENSE-APACHE \
                ${
                  lib.optionalString canRun (lib.concatMapStringsSep " " (c: "completions/${c.file}") completions)
                }; do
              [ -f "$root/$member" ] || fail "the archive holds no $member"
            done
            [ -x "$root/safix" ] || fail "the archived command is not executable"

            ${lib.optionalString canRun ''
              reported="$("$root/safix" --version)"
              [ "$reported" = "safix ${version}" ] \
                || fail "the archived command reports '$reported', not 'safix ${version}'"
            ''}

            # A store path, not the bare directory name: the command's own
            # sources name `/nix/store` as a directory it reasons about.
            if rg --text --only-matching --no-filename '${builtins.storeDir}/[0-9a-z]{32}-[^/ ]*' "$root"; then
              fail "the archive names the store paths above"
            fi
            touch "$out"
          '';
    in
    {
      packages = {
        safix-standalone = standalone;
        safix-release-archive = archive;
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-release-packages = linux.packages;
        safix-upgrade-fixture = linux.previous;
      };

      checks = {
        safix-nixpkgs = pkgs.callPackage ./package.nix { };
        safix-release-archive = archiveCheck;
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-release-packages = linux.check;
        # The linux command is a static executable: it asks the kernel for no
        # program interpreter and names no shared library, so there is nothing
        # for the host to supply. `ldd` is not used because it runs the loader
        # it is asking about; the program headers and dynamic section say the
        # same thing without executing anything.
        safix-release-static =
          pkgs.runCommand "safix-release-static"
            {
              binary = "${standalone}/bin/safix";
              nativeBuildInputs = [
                pkgs.file
                pkgs.binutils-unwrapped
              ];
            }
            ''
              fail() { echo "$*" >&2; exit 1; }
              file -b "$binary"
              if readelf --program-headers --wide "$binary" | grep -q 'INTERP'; then
                fail "$binary requests a program interpreter"
              fi
              needed="$(readelf --dynamic --wide "$binary" | grep '(NEEDED)' || true)"
              [ -z "$needed" ] || fail "$binary names shared libraries: $needed"
              reported="$("$binary" --version)"
              [ "$reported" = "safix ${version}" ] \
                || fail "the command reports '$reported', not 'safix ${version}'"
              touch "$out"
            '';
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
        # The darwin command loads only what the system ships: every library it
        # names is an absolute path outside the store, and no run path points
        # into it.
        safix-release-system-libraries =
          pkgs.runCommand "safix-release-system-libraries"
            {
              binary = "${standalone}/bin/safix";
              nativeBuildInputs = [ pkgs.cctools ];
            }
            ''
              fail() { echo "$*" >&2; exit 1; }
              otool -L "$binary"
              if otool -L "$binary" | tail -n +2 | grep -v '^[[:space:]]*/\(usr/lib\|System/Library\)/'; then
                fail "$binary loads the libraries above from outside the system"
              fi
              if otool -l "$binary" | grep -A2 LC_RPATH | grep '${builtins.storeDir}'; then
                fail "$binary carries a run path into the store"
              fi
              touch "$out"
            '';
      };
    };
}
