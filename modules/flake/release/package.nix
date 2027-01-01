{
  lib,
  stdenv,
  rustPlatform,
  fetchFromGitHub,
  installShellFiles,
  makeWrapper,
  versionCheckHook,
  age,
  bash,
  bubblewrap,
  coreutils,
  gitMinimal,
  gnupg,
  nix,
  openssh,
  openssl,
  sops,
  ssh-to-age,
}:
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "safix";
  version = "0.9.1";

  src = fetchFromGitHub {
    owner = "sernl";
    repo = "safix";
    tag = "v${finalAttrs.version}";
    hash = "sha256-CcpridYUezeBHxfJbU4bQuOAXFf7SqDsMU1qNMuQ1UQ=";
  };
  cargoHash = "sha256-9BSwyNACW0hvpz3x5WVAPeLZH6mwHBE4S+sMnp7CncI=";

  nativeBuildInputs = [
    installShellFiles
    makeWrapper
  ];
  cargoBuildFlags = [
    "--package"
    "safix"
    "--bin"
    "safix"
  ];
  cargoTestFlags = finalAttrs.cargoBuildFlags;
  postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd safix \
      --bash <($out/bin/safix completions bash) \
      --zsh <($out/bin/safix completions zsh) \
      --fish <($out/bin/safix completions fish) \
      --nushell <($out/bin/safix completions nushell)
  '';
  postFixup = ''
    wrapProgram $out/bin/safix --prefix PATH : ${
      lib.makeBinPath (
        [
          age
          bash
          coreutils
          gitMinimal
          gnupg
          nix
          openssh
          openssl
          sops
          ssh-to-age
        ]
        ++ lib.optional stdenv.hostPlatform.isLinux bubblewrap
      )
    }
  '';

  nativeInstallCheckInputs = [ versionCheckHook ];
  doInstallCheck = true;

  meta = {
    description = "Manage secrets in Git with SOPS and age";
    homepage = "https://github.com/sernl/safix";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "safix";
    platforms = [
      "aarch64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
})
