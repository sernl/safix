# The secretspec releases the endpoint's checks run against, each as the CLI a
# user installs and the source of the same tag, from which the IPC conformance
# runner is built.
#
# 0.21.1 is what the pinned nixpkgs packages, with its source the flake input
# `secretspec-src`. 0.22.0 is what nixos-unstable packages, and it changed what
# an endpoint meets: integers on the wire are bounded, responses may carry
# members the client does not know, and a read the endpoint answers
# `unavailable` is sent again. Its CLI is the pinned nixpkgs derivation moved to
# the release, with the changes nixos-unstable's derivation for it makes (aws-lc
# for its TLS, and upstream's fix for a SIGPIPE when a child exits); its source
# is the upstream `v0.22.0` tag.
{ pkgs, inputs }:
let
  secretspec_0_22_0 = pkgs.secretspec.overrideAttrs (
    finalAttrs: previous: {
      version = "0.22.0";
      src = pkgs.fetchCrate {
        inherit (finalAttrs) pname version;
        hash = "sha256-SoqZ53c31tHodUPxdZHlXirCElRBe2brrbjH4/aWkaE=";
      };
      cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
        inherit (finalAttrs) pname version src;
        hash = "sha256-bUdk7mNGyjODIHNJn3fmxYZlNVU+O+/Xj7WtBQovhPI=";
      };
      patches = (previous.patches or [ ]) ++ [
        (pkgs.fetchpatch2 {
          name = "fix-sigpipe-on-child-exit.patch";
          url = "https://github.com/cachix/secretspec/commit/a1da5201cc326d2b7238a43570f3351ed21b8822.patch?full_index=1";
          relative = "secretspec";
          hash = "sha256-bxg4czIewRCUm4OK7kwbjfnYehIY+1/GzmJQH4KjxAo=";
        })
      ];
      nativeBuildInputs = (previous.nativeBuildInputs or [ ]) ++ [ pkgs.pkg-config ];
      buildInputs = (previous.buildInputs or [ ]) ++ [ pkgs.aws-lc ];
      # secretspec's own tests are its evidence, and nixos-unstable's builders
      # run them for the 0.22.0 it ships; here the release only has to be the
      # one the checks name.
      doCheck = false;
      nativeInstallCheckInputs = [ pkgs.versionCheckHook ];
      doInstallCheck = true;
    }
  );
in
{
  "0.21.1" = {
    cli = pkgs.secretspec;
    source = inputs.secretspec-src;
  };
  "0.22.0" = {
    cli = secretspec_0_22_0;
    source = pkgs.fetchFromGitHub {
      owner = "cachix";
      repo = "secretspec";
      tag = "v0.22.0";
      hash = "sha256-87nFqYWoIu9G5gdzIkH/AsrF/cHDk6O4KG3UvFzduXw=";
    };
  };
}
