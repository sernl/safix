## ADDED Requirements

### Requirement: A plan is generated from another tool's own configuration

`safix migrate plan` SHALL read agenix's rules file and hosts' `age.secrets`, agenix-rekey's hosts' `age.rekey` and `age.secrets`, or sops-nix's hosts' `sops.secrets` and the SOPS files they name, and SHALL write a declared plan and the declarations its entries land in.
It SHALL decrypt nothing and SHALL refuse to replace any file it would write.
It SHALL write `declarations.toml` only when every audience is people and no entry names a path, and SHALL say why when it does not.

#### Scenario: An agenix host configuration names, places and grants its entries

- **WHEN** a plan is generated from agenix's example rules and a host configuration declaring `passwordfile-user1`, `named-owner` owned by `getpsyched` and a disabled secret
- **THEN** `declarations.nix` declares `named-owner` with that owner and group and grants both entries to the machine
- **AND** the disabled secret is not in the plan
- **AND** no `declarations.toml` is written, and the report says a machine is granted

#### Scenario: agenix-rekey sources land for the holder and the host

- **WHEN** a plan is generated from an agenix-rekey host with `--holder` and is run
- **THEN** each value opens for the holder and, unless it is intermediary, for the host, and for nobody else
- **AND** the `alnum` generator is declared as a 48-character alphanumeric password
- **AND** the report says the locally rekeyed files are neither migrated nor deleted

#### Scenario: sops-nix secrets land with the audience their metadata names

- **WHEN** a plan is generated from a sops-nix host whose secrets file is encrypted to two admins and is run
- **THEN** each value opens for both admins and not for the server whose key the file does not carry

### Requirement: Every key is named, never guessed

Every public key a source is encrypted to SHALL become a subject named by the subjects file, by the host whose key it is, or by `--holder` for a master identity.
Names sharing a key SHALL be one subject under the first name.
A key nothing names SHALL be refused, listing every secret that uses it and the anchor `.sops.yaml` gives it.
A key claimed by both a person and a machine, and a person named only by card or plugin keys, SHALL be refused.

#### Scenario: An unnamed key is refused

- **WHEN** the subjects file names neither key of an agenix rules file
- **THEN** generation is refused naming each key and `secret1.age` beside it
- **AND** nothing is written

### Requirement: A name safix cannot declare is refused with its rename

An entry name outside safix's alphabet, and two sources reaching one name, SHALL be refused with the `--rename <source>=<name>` that resolves it.

#### Scenario: agenix's leading-hyphen file needs a name

- **WHEN** a plan is generated from a rules file naming `-leading-hyphen-filename.age`
- **THEN** generation is refused with `--rename '-leading-hyphen-filename.age=<name>'`
- **AND** passing that rename generates the plan

### Requirement: Foreign Nix is evaluated under stated restrictions

The rules file SHALL be evaluated with `restrict-eval` confined to its repository and no search path.
A hosts file SHALL be evaluated with nix's defaults, and a flake in nix's pure flake mode.
Each evaluation SHALL print a projection of names, files, placements and public keys alone.

#### Scenario: A rules file cannot read outside its repository

- **WHEN** a rules file reads an absolute path outside its repository
- **THEN** generation is refused with nix's restricted-mode diagnosis
