<!-- Rows for the "Coming from secretspec providers" table, for the integration pass to merge; not a page of its own. -->

| secretspec provider | safix equivalent | Directions and modes |
| --- | --- | --- |
| `sops` | safix's own storage: every safix entry is a value in a SOPS document under `secrets/`, written with `safix set` and read with `safix get`, so there is nothing to sync to; a sops file safix does not manage is read through secretspec's own `sops://` provider | Not a sync target; no modes |
| `age` | safix's own storage: an entry declared with the `age` ciphertext format is a raw age file safix writes and reads itself; whether secretspec's dotenv-in-age blob shares that layout was not checked | Not a sync target; no modes |
| `lastpass` | the `lastpass` sync target, `flake.safix.lastpass.mappings` | Both directions; `safix-to-lastpass`, `lastpass-to-safix`, `two-way` and `backup` |
| `protonpass` | the `protonpass` sync target, `flake.safix.protonpass.mappings` | Both directions, without changing an existing item: `protonpass-to-safix`; `safix-to-protonpass` and `backup` create an absent item and refuse to change one; `two-way` refused |
| `dashlane` | the `dashlane` sync target, `flake.safix.dashlane.mappings` | Dashlane into safix only: `dashlane-to-safix`; every mode that writes Dashlane is refused, because `dcli` cannot write |
| `bws` | the `bws` sync target, `flake.safix.bws.mappings` | Bitwarden Secrets Manager into safix only: `bws-to-safix`; every mode that writes it is refused, because `bws` takes a value only in an argument vector |
| `passbolt` | the `passbolt` sync target, `flake.safix.passbolt.mappings` | Passbolt into safix only: `passbolt-to-safix`; every mode that writes it is refused, because `go-passbolt-cli` takes a password only in an argument vector |
| `keeper` | the `keeper` sync target, `flake.safix.keeper.mappings`, through Keeper Commander rather than the Secrets Manager SDK secretspec links | Keeper into safix only: `keeper-to-safix`; every mode that writes it is refused, because Commander has no private way to take a password |
| `onepassword`, `op` | the `1password` sync target, `flake.safix.onepassword.mappings`, with the `op` session you signed in to | Both directions; `safix-to-1password`, `1password-to-safix`, `two-way` and `backup` |
| `onepassword+token` | the same `1password` target, with `OP_SERVICE_ACCOUNT_TOKEN` set in the environment `op` inherits | Both directions, all four modes, in the vaults the service account was granted |
| 1Password Connect, for which secretspec v0.22.0 registers no provider | the same `1password` target, with `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` set in the environment `op` inherits | 1Password into safix only: `1password-to-safix`; modes that write are refused, because 1Password documents no `op` command that writes through a Connect server |
