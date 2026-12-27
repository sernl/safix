## ADDED Requirements

### Requirement: A host installs a converted certificate or key

`safix.convertedSecrets.<name>` SHALL install the certificate, chain, issuers or PKCS#8 key held by the resolved secret `from` names, in the encoding `format` names, at every scope, as an entry of `safix.secrets` of its own.
The entry SHALL read its source's document, key and ciphertext format, and the manifest SHALL carry `conversion` for it and for no other entry.
The value SHALL be converted in memory after decryption and before the generation is made.

#### Scenario: A service is handed DER

- **WHEN** a host declares `"tls.der"` from a resolved PEM bundle as `x509_certificate` in `der`
- **THEN** the installed file equals what `openssl x509 -outform DER` writes from the bundle's first certificate, and the bundle's own file is unchanged

#### Scenario: A value that does not convert keeps the previous generation

- **WHEN** the source's value no longer holds what a converted entry asks for
- **THEN** the installation refuses with `safix::key_unconvertible` naming the entry, and the live generation is the one before it

#### Scenario: A conversion a host cannot carry out is refused before activation

- **WHEN** a converted secret takes the name of a resolved one, reads from an unresolved or a converted one, or asks for a chain in `der`
- **THEN** evaluation fails naming it
- **AND** a manifest whose template references a secret converted to `der` fails its check
