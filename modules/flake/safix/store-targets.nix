# Every store target added since the first four, by the attribute it is
# declared under, `flake.safix.<key>`. A target registers by appending one line
# here, `<key> = import ./<module>.nix { inherit lib; };`, whose module is a
# call to ./store-target.nix's `make` with that same key; ./options.nix,
# ./default.nix, ./mirrors.nix and ./checks.nix read this set, so nothing else
# in those files names a target.
#
# The runtime's half of the registration is `StoreTarget` in
# `crates/safix-core/src/target_report.rs`, keyed by each target's word.
{ lib }:
{
  openbao = (import ./secret-stores.nix { inherit lib; }).openbao;
  hashicorpVault = (import ./secret-stores.nix { inherit lib; }).hashicorpVault;
  awsSecretsManager = (import ./secret-stores.nix { inherit lib; }).awsSecretsManager;
  awsParameterStore = (import ./secret-stores.nix { inherit lib; }).awsParameterStore;
  googleSecretManager = (import ./cloud-secret-stores.nix { inherit lib; }).googleSecretManager;
  azureKeyVault = (import ./cloud-secret-stores.nix { inherit lib; }).azureKeyVault;
  scalewaySecretManager = (import ./cloud-secret-stores.nix { inherit lib; }).scalewaySecretManager;
}
