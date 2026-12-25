| secretspec provider | safix target | Directions and modes | Observed |
| --- | --- | --- | --- |
| `gcsm` | `google-secret-manager` | both directions; `safix-to-google-secret-manager`, `google-secret-manager-to-safix`, `two-way`, `backup` | stub only, written from google-cloud-sdk 591.0.0's source; the service is unobserved |
| `akv` | `azure-key-vault` | both directions; `safix-to-azure-key-vault`, `azure-key-vault-to-safix`, `two-way`, `backup` | stub only, written from azure-cli 2.91.0's source; the service is unobserved |
| `scaleway` | `scaleway-secret-manager` | both directions; `safix-to-scaleway-secret-manager`, `scaleway-secret-manager-to-safix`, `two-way`, `backup` | stub only, written from scaleway-cli 2.62.0's source; the service is unobserved |
