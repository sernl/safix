{
  flake.safix.users.alice.private.tls-key.generator.prompts.tls-key = {
    type = "multiline-hidden";
    description = "the PEM private key the CA issued";
    persist = true;
  };
}
