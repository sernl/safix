<!-- Rows for the "Coming from secretspec providers" table, for the integration pass to merge; not a page of its own. -->

| secretspec provider | safix equivalent | Directions and modes |
| --- | --- | --- |
| `sops` | safix's own storage: every safix entry is a value in a SOPS document under `secrets/`, written with `safix set` and read with `safix get`, so there is nothing to sync to; a sops file safix does not manage is read through secretspec's own `sops://` provider | Not a sync target; no modes |
| `age` | safix's own storage: an entry declared with the `age` ciphertext format is a raw age file safix writes and reads itself; whether secretspec's dotenv-in-age blob shares that layout was not checked | Not a sync target; no modes |
| `lastpass` | the `lastpass` sync target, `flake.safix.lastpass.mappings` | Both directions; `safix-to-lastpass`, `lastpass-to-safix`, `two-way` and `backup` |
| `protonpass` | the `protonpass` sync target, `flake.safix.protonpass.mappings` | Both directions, without changing an existing item: `protonpass-to-safix`; `safix-to-protonpass` and `backup` create an absent item and refuse to change one; `two-way` refused |
| `dashlane` | the `dashlane` sync target, `flake.safix.dashlane.mappings` | Dashlane into safix only: `dashlane-to-safix`; every mode that writes Dashlane is refused, because `dcli` cannot write |
