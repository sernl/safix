| secretspec provider | safix target | Directions and modes | Observed |
| --- | --- | --- | --- |
| `openbao` | `openbao` | both directions; `safix-to-openbao`, `openbao-to-safix`, `two-way`, `backup` | against `bao` 2.7.2 and `bao server -dev`, and through a stub |
| `vault` | `hashicorp-vault` | both directions; `safix-to-hashicorp-vault`, `hashicorp-vault-to-safix`, `two-way`, `backup` | stub only; `vault` is unfree |
| `awssm` | `aws-secrets-manager` | both directions; `safix-to-aws-secrets-manager`, `aws-secrets-manager-to-safix`, `two-way`, `backup` | awscli2 2.36.31 against moto 5.2.3, and through a stub; AWS itself unobserved |
| `awsps` | `aws-parameter-store` | both directions; `safix-to-aws-parameter-store`, `aws-parameter-store-to-safix`, `two-way`, `backup` | awscli2 2.36.31 against moto 5.2.3, and through a stub; AWS itself unobserved |
| `gcp` | none yet | none | none |
| `akv` | none yet | none | none |
| `scaleway` | none yet | none | none |
| `doppler` | none yet | none | none |
| `infisical` | none yet | none | none |
| `fly` | none | none; not assessed | none |
| `cloudflare` | none | none; not assessed | none |
