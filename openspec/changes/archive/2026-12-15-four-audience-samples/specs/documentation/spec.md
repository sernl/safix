# Spec Delta

## MODIFIED Requirements

### Requirement: Every verb and every option is documented exactly once

The README together with `docs/` SHALL document each subcommand and each option of the declaration and profile namespaces in exactly one place. The README SHALL give the shortest path for each way of using safix, each walking one checked sample, and SHALL link to the reference for anything it does not expand. It SHALL NOT state how many subcommands there are.

#### Scenario: The verb inventory is one table

- **WHEN** a reader looks for what the command can do
- **THEN** one table in the reference carries one row per subcommand, stating what it does, what it reads, what it writes, and whether it needs a terminal
- **AND** the subcommand that no operator types is present and marked as such, rather than omitted from the inventory and documented elsewhere

#### Scenario: A verb documented twice is a defect

- **WHEN** a subcommand's behaviour is described outside the row and the one page that expands it
- **THEN** that is a defect of the same class as a contradiction, because two sites drift and the reader cannot tell which is current
- **AND** a README snippet that shows a verb in use is not a second site, because it states no behaviour the reference does not

#### Scenario: No count of verbs appears

- **WHEN** the documentation set is read for a number of subcommands
- **THEN** no sentence states one

#### Scenario: Every option has exactly one documentation site

- **WHEN** an option of the declaration namespace or of either scope's profile namespace is looked up
- **THEN** it is found in exactly one reference page
- **AND** an option present in no reference page is undocumented, which is a defect rather than an omission left to the option's own description

#### Scenario: Each audience has a path

- **WHEN** a first-time reader on NixOS, on NixOS with the dendritic pattern, with home-manager, or without Nix opens the README
- **THEN** one section gives that reader's shortest path and links its sample and its guide

### Requirement: README snippets are lifted from a checked example

Every nix block in the README SHALL name the file, or region of a file, under `examples/` it was lifted from and SHALL be byte-identical to it. A console block that names a region SHALL show that region's commands in order. A check SHALL hold both, and other checks SHALL evaluate or run each sample. A nix block that names nothing is a defect.

#### Scenario: A README block matches its source

- **WHEN** a nix block in the README names `examples/nixos/web.nix`
- **THEN** its body is byte-identical to that file, or to the region the block names

#### Scenario: A command block matches its tested sequence

- **WHEN** a console block names `examples/without-nix/walk.sh#quickstart`
- **THEN** its `$` lines, without the prompt, are that region's lines

#### Scenario: Drift fails a check

- **WHEN** a sample file changes and the README does not
- **THEN** the snippet check fails naming the block and the file

#### Scenario: The example builds

- **WHEN** the samples are checked
- **THEN** each NixOS host and home profile evaluates to its build derivation and the no-Nix sequence runs against the built command
