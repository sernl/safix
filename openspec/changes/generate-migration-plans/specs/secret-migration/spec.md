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

#### Scenario: A flake's store copies are traced back to the flake

- **WHEN** a plan is generated with `--flake` from a flake whose `nixosConfigurations` are the hosts file of another run
- **THEN** `declarations.nix` is the same as that run's
- **AND** every source in the plan is a file in the flake, not its copy in the store

### Requirement: Generated declarations evaluate as safix declarations

The `declarations.nix` the generator writes SHALL evaluate through `mkVault`, giving each entry the recipients the source tool encrypts it to, together with every further key the subjects file names for the same person.

#### Scenario: Each tool's documented example evaluates

- **WHEN** the declarations generated from agenix's, agenix-rekey's and sops-nix's documented examples are evaluated through `mkVault`
- **THEN** each entry's recipients are the keys the source tool's configuration gives it

### Requirement: Placement and generator options carry over where safix declares them

An agenix secret with `symlink = false` SHALL be declared with `delivery = "copy"`.
An agenix-rekey generator's `tags` SHALL be declared as the safix generator's `tags`.
Generator `dependencies` SHALL be reported and not declared, because agenix-rekey's built-in generators read none and a typed safix generator takes none.

#### Scenario: A copied secret and a tagged generator

- **WHEN** a plan is generated from an agenix host with `symlink = false` on a secret and from an agenix-rekey host whose `alnum` generator has the tag `wifi`
- **THEN** the first entry is declared with `delivery = "copy"`
- **AND** the second entry's generator is declared with `tags = [ "wifi" ]`
