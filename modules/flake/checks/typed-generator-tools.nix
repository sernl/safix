# Holds typed generators to the tools that consume what they mint.
#
# `crates/safix/tests/typed_generators.rs` judges each key type by the program
# that would read it: `wg pubkey` over the stored WireGuard key, `age-keygen -y`
# over the identity, `ssh-keygen -y` over the SSH and RSA keys, `gpg
# --show-keys` over the OpenPGP certificate, `cryptography` signing with each
# private JWK and verifying with its public half, and `openssl` reading the
# certificate, the key and the PKCS#12 of an `x509_identity`. `openssh`,
# `gnupg` and `age` are among the backends every check carries; the other
# three are carried here alone, because nothing else in the suite reads them.
#
# The whole-suite run in `checks.safix-integration` does not carry those three
# as inputs, and a test whose tool is absent says so and asserts nothing. Here
# `SAFIX_TEST_REQUIRE_TOOLS` turns that absence into a failure, so this check
# cannot pass by skipping. It is linux-only because the `x509_identity`
# fragment runs inside bubblewrap, which nixpkgs provides on linux alone.
#
# `checks.safix-typed-generator-rotation` holds that a typed generator is a
# generator like any other: a script reading its value is downstream of it, a
# regeneration and an overdue rotation carry the cascade, and an edited option
# reads as definition drift.
#
# `checks.safix-key-conversions` holds the two types that derive a value from
# others, `pkcs12_keystore` and `reencoded_private_key`, to `openssl` and to
# Java's `keytool`, which is the reader a keystore is mostly written for. The
# Java runtime is an input of this check alone. With the comparison of
# neighbouring certificates dropped from `convert.rs`, its
# `each_source_a_keystore_cannot_use_is_refused_by_name` fails, because
# `openssl verify -partial_chain` accepts a certificate as its own issuer.
#
# Drills, observed with `nix build` of `safix-typed-generator-tools`: the
# x25519 scalar left unclamped fails `the_private_key_is_clamped` while the
# `wg pubkey` comparison still passes; the public half derived from a second
# scalar fails `the_wireguard_public_half_is_what_wg_derives`; a second key's
# `.pub` with the self-check bypassed fails
# `the_public_line_is_what_ssh_keygen_derives`, and with the self-check the run
# refuses the mint; `dp` dropped from the RSA JWK fails
# `a_jwk_signs_what_its_public_half_verifies`; an encryption subkey added
# unconditionally fails the OpenPGP test on its signing-only key; the
# `subjectAltName` extension dropped from `x509.sh` fails the x509 test; the
# envelope probed unconditionally fails `a_typed_run_needs_no_backend`.
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };
      tools = [
        pkgs.openssh
        pkgs.gnupg
        pkgs.age
        pkgs.wireguard-tools
        pkgs.openssl
        (pkgs.python3.withPackages (python: [ python.cryptography ]))
      ];
      requiring =
        check:
        check.overrideAttrs (old: {
          env = old.env // {
            SAFIX_TEST_REQUIRE_TOOLS = "1";
          };
        });
    in
    lib.mkMerge [
      {
        checks.safix-typed-generator-rotation =
          integration.runOne config.checks.safix-integration "safix-typed-generator-rotation" "generators"
            "a_typed_generator_cascades_and_rotates_like_a_script";
      }
      (lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
        checks.safix-typed-generator-tools = requiring (
          integration.runOneWith tools config.checks.safix-integration "safix-typed-generator-tools"
            "typed_generators"
            ""
        );

        checks.safix-key-conversions = requiring (
          integration.runOneWith [
            pkgs.openssl
            pkgs.jre_headless
          ] config.checks.safix-integration "safix-key-conversions" "key_conversions" ""
        );
      })
    ];
}
