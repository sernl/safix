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
  secretService = import ./secret-service.nix { inherit lib; };
  lastpass = import ./lastpass.nix { inherit lib; };
  protonpass = import ./protonpass.nix { inherit lib; };
  dashlane = import ./dashlane.nix { inherit lib; };
  bws = import ./bws.nix { inherit lib; };
  passbolt = import ./passbolt.nix { inherit lib; };
  keeper = import ./keeper.nix { inherit lib; };
  sopsFile = import ./sops-file.nix { inherit lib; };
  ageDotenv = import ./age-dotenv.nix { inherit lib; };
  gopass = import ./gopass.nix { inherit lib; };
  passage = import ./passage.nix { inherit lib; };
  ejson = import ./ejson.nix { inherit lib; };
  kubernetes = import ./kubernetes.nix { inherit lib; };
  macosKeychain = import ./macos-keychain.nix { inherit lib; };
  setec = import ./setec.nix { inherit lib; };
  openbao = (import ./secret-stores.nix { inherit lib; }).openbao;
  hashicorpVault = (import ./secret-stores.nix { inherit lib; }).hashicorpVault;
  awsSecretsManager = (import ./secret-stores.nix { inherit lib; }).awsSecretsManager;
  awsParameterStore = (import ./secret-stores.nix { inherit lib; }).awsParameterStore;
  googleSecretManager = (import ./cloud-secret-stores.nix { inherit lib; }).googleSecretManager;
  azureKeyVault = (import ./cloud-secret-stores.nix { inherit lib; }).azureKeyVault;
  scalewaySecretManager = (import ./cloud-secret-stores.nix { inherit lib; }).scalewaySecretManager;
  doppler = (import ./config-stores.nix { inherit lib; }).doppler;
  infisical = (import ./config-stores.nix { inherit lib; }).infisical;
  fly = import ./fly.nix { inherit lib; };
  cloudflare = import ./cloudflare.nix { inherit lib; };
  cloudflareWorker = import ./cloudflare-worker.nix { inherit lib; };
  vercel = import ./vercel.nix { inherit lib; };
  gitlab = import ./gitlab.nix { inherit lib; };
  heroku = import ./heroku.nix { inherit lib; };
}
