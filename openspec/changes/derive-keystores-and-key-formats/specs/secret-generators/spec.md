# secret-generators Delta

## ADDED Requirements

### Requirement: A keystore is derived from a key, its certificate and an optional chain

A typed generator of type `pkcs12_keystore` SHALL write a PKCS#12 file holding the private key, the certificate and the chain of the entries its `key`, `certificate` and `chain` options name, under the password the entry named by `password` holds.
An empty password SHALL be written only for `empty_password = true`.
The value SHALL be the file itself in a `binary` or `age` entry and one line of base64 of it in any other.

#### Scenario: What went in is what comes out

- **WHEN** a keystore is generated from an RSA, an EC or an Ed25519 key, its certificate and two issuers
- **THEN** OpenSSL opens it with the password and gives back that key, that certificate and those issuers in that order

#### Scenario: Java reads it

- **WHEN** `keytool` lists a generated keystore with its password
- **THEN** it reports one private key entry under the friendly name, with the certificate and its chain

#### Scenario: No password and no word for it

- **WHEN** a declaration names neither `password` nor `empty_password = true`, or both
- **THEN** evaluation refuses it in both resolvers

### Requirement: A keystore has one encryption profile

A keystore SHALL be encrypted with AES-256-CBC under PBKDF2 with HMAC-SHA-256, SHALL be protected by a SHA-256 MAC, and SHALL use 200,000 iterations for each, with no option for another profile.

#### Scenario: OpenSSL describes the file

- **WHEN** `openssl pkcs12 -info` describes a generated keystore
- **THEN** both encrypted parts are PBES2, PBKDF2, AES-256-CBC, 200000 iterations and hmacWithSHA256, and the MAC is sha256 with 200000 iterations

### Requirement: A private key is re-encoded without becoming another key

A typed generator of type `reencoded_private_key` SHALL write the key of the entry `key` names as PKCS#8, as PKCS#1 for an RSA key, or as SEC1 for an EC key, as `format` says.
A key that has no such form SHALL be refused naming its algorithm.

#### Scenario: There and back

- **WHEN** a PKCS#1 key is re-encoded as PKCS#8 and that as PKCS#1
- **THEN** the last holds the DER of the first

#### Scenario: An Ed25519 key

- **WHEN** the source is an Ed25519 key
- **THEN** the run is refused saying it has one form, which it is already in

### Requirement: A derived value names its sources and depends on them

The entries the options of `pkcs12_keystore` and `reencoded_private_key` name SHALL be projected as the generator's dependencies by both resolvers, and an authored `dependencies` SHALL stay refused.
In a declaration file an option SHALL name the declaration key of a stored entry of the same profile.

#### Scenario: A source is written later

- **WHEN** a source is written after the value was derived
- **THEN** `check` reports `safix::check::derived_value_stale`
- **AND** `safix generate --regenerate` renews the value and clears the report

#### Scenario: The two surfaces agree

- **WHEN** one declaration file declaring both types under two profiles is resolved by the Nix resolver and by the Rust resolver
- **THEN** the placements and the plans are equal, the order included

#### Scenario: Two conversions name each other

- **WHEN** each of two generators names the other as its source
- **THEN** both resolvers refuse the declaration as a cycle

### Requirement: A derived value reaches nobody its sources do not reach

Evaluation SHALL refuse a `pkcs12_keystore` or `reencoded_private_key` generator whose entry has a recipient that a source stored encrypted does not have, naming the source and who cannot read it.

#### Scenario: The keystore alone is granted

- **WHEN** alice grants bob the keystore and not its key
- **THEN** both resolvers refuse the declaration, naming the key and bob

#### Scenario: Everything in it is granted

- **WHEN** alice grants bob the keystore and each encrypted source
- **THEN** the declaration resolves

### Requirement: A source is judged by name before anything is written

A source that is not what the option naming it takes SHALL be refused with `safix::generator_source_refused`, naming the option, the entry and what is wrong, quoting nothing the entry holds, with nothing written.

#### Scenario: Sources that do not belong together

- **WHEN** the certificate certifies another key, the chain is out of order, the chain holds the certificate itself or a private key, or the chain holds no certificate
- **THEN** the run is refused naming that entry

#### Scenario: Keys that cannot be used

- **WHEN** the key is encrypted, is in OpenSSH's format, is of an unsupported algorithm or is not a key
- **THEN** the run is refused naming which

#### Scenario: A password OpenSSL would shorten

- **WHEN** the password holds a line break or a NUL, or is longer than 1023 bytes
- **THEN** the run is refused, because the keystore would open with another password than the entry holds

### Requirement: A PKCS#12 file is never a source

A source holding a PKCS#12 file, in DER or in base64, SHALL be refused with `safix::pkcs12_not_imported`, giving the reason and the OpenSSL commands that extract the key, the certificate and the chain as PEM.

#### Scenario: A keystore named as a key

- **WHEN** an option names an entry holding a PKCS#12 file, one safix wrote included
- **THEN** the run is refused before OpenSSL reads the file, and nothing is written

### Requirement: A conversion runs OpenSSL in the envelope without nix

A `pkcs12_keystore` or `reencoded_private_key` generator SHALL run the OpenSSL safix resolves for itself inside the envelope a script gets, with no network, an empty environment but for OpenSSL's configuration path, and no value in an argument vector.
It SHALL need no nix, and where the envelope cannot be applied the run SHALL refuse with `safix::sandbox_unavailable` before any generator mints.

#### Scenario: A project with no nix

- **WHEN** both types are declared in a `safix.toml` and `safix generate` runs where nix cannot be started
- **THEN** both mint

#### Scenario: What a process list shows

- **WHEN** the argument vectors and environments of the processes a conversion starts are recorded
- **THEN** they hold paths and option names, and neither the password nor any part of the key

### Requirement: A derived value is read back before it is stored

A result of either type SHALL be read back through OpenSSL and compared with its sources before it is stored, and a difference refused with `safix::typed_generator_mismatch`.

#### Scenario: A keystore that is not its sources

- **WHEN** the keystore, opened with its password, gives back another key, certificate or chain than the sources hold
- **THEN** the run is refused and nothing is written

## MODIFIED Requirements

### Requirement: Generation refuses without a sandbox backend

When no sandbox backend is available, generation SHALL refuse before any fragment runs, naming the backend it looked for and what supplies it.
The refusal SHALL NOT be convertible into an unsandboxed run.
A run whose generators include no fragment and no conversion SHALL NOT probe for a backend, and a run that includes no fragment SHALL NOT need nixpkgs.

#### Scenario: The refusal precedes every fragment

- **WHEN** generation starts on a machine where the platform's backend is unavailable
- **THEN** it refuses before the first fragment runs
- **AND** the refusal names the missing backend and its remedy

#### Scenario: An unsupported platform is told so

- **WHEN** generation starts on a platform with no backend at all
- **THEN** the refusal says the platform has no envelope
- **AND** nothing runs unsandboxed in its place

#### Scenario: A run with no fragment needs no envelope

- **WHEN** every generator in a run is typed, none is `command`, `x509_identity`, `pkcs12_keystore` or `reencoded_private_key`, and none declares a validation fragment
- **THEN** the run mints on a machine with no backend and no nix
- **AND** a run that includes any fragment still probes once, before the first generator

#### Scenario: The probe asks the question a fragment asks

- **WHEN** the platform's backend runs but will not apply the envelope a fragment gets, as a macOS runner applies `(allow default)` and refuses the fragment's deny-by-default profile
- **THEN** generation refuses with `sandbox_unavailable` before the first fragment runs
- **AND** the probe's answer came from a command that does nothing, spawned through nix inside the validation fragment's own envelope, on linux and on darwin alike
