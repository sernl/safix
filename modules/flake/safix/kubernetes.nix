# The declared relationship between a safix entry and one key of a Kubernetes
# Secret.
#
# The cluster is named by a kubeconfig context and never left to the current one,
# which is whatever the operator's last command made it. Whether the cluster
# answers and what the operator may do there are run-time questions
# `crates/safix-core/src/kubernetes.rs` answers with kubectl.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # What ends the name a two-way mapping's last agreement is kept under:
  # `kubernetes::STATE_SUFFIX`.
  stateSuffix = ".safix-sync-state";

  subdomain =
    name:
    builtins.stringLength name <= 253
    && builtins.match "[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*" name != null;
in
storeTarget.make {
  word = "kubernetes";
  key = "kubernetes";
  title = "a Kubernetes Secret";
  capabilities = fields.channels.kubernetes;
  addressOf = side: "${side.namespace}/${side.secret}#${side.key}";

  settingsOptions.context = lib.mkOption {
    type = lib.types.nullOr lib.types.str;
    default = null;
    example = "production";
    description = ''
      The kubeconfig context every mapping reaches, as `kubectl config
      get-contexts` lists it. Required once a mapping is declared: kubectl's
      current context changes with whatever was last run, and a secret written
      to the wrong cluster cannot be taken back.
    '';
  };

  settingsProblems =
    record:
    lib.optional (
      record.mappings != { } && record.context == null
    ) ".context is not set, and safix never writes to whichever context happens to be current";

  sideOptions = {
    namespace = lib.mkOption {
      type = lib.types.str;
      example = "grafana";
      description = "The namespace the Secret is in. It has to be there already.";
    };

    secret = lib.mkOption {
      type = lib.types.str;
      example = "grafana-admin";
      description = ''
        The Secret's name. One that is not there is created with the type
        `Opaque`; one that is keeps its type, its labels and its other keys.
      '';
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "admin-password";
      description = "The key inside the Secret that holds the value.";
    };
  };

  sideDescription = ''
    The Kubernetes half: a namespace, a Secret and one key in it. Names are
    readable by anyone who may list Secrets, and never secrets themselves.
  '';

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix side.secret;
    why = "a Secret whose name ends in '${stateSuffix}' is where safix records a two-way mapping's last agreement";
  };

  sideProblem =
    side:
    if !(subdomain side.namespace) then
      "is in a namespace Kubernetes could not have"
    else if !(subdomain side.secret) then
      "is a Secret name Kubernetes does not accept"
    else if
      builtins.match "[-._a-zA-Z0-9]+" side.key == null || side.key == "." || lib.hasPrefix ".." side.key
    then
      "is a key a Secret cannot hold"
    else
      null;
}
