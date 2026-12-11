## MODIFIED Requirements

### Requirement: Module entrypoints keep both published names and import nothing

The package's consumption modules SHALL be published under `nixosModules.{safix,default}`, `darwinModules.{safix,default}` and `homeModules.{safix,default}`, with `homeManagerModules` as an alias of `homeModules`, and the two names within each scope SHALL name the same value.
Every published module SHALL import nothing outside its own file, so that any of them is importable as a plain file path with no flake, no flake-parts, and no `inputs.safix` present anywhere in the importing tree.

#### Scenario: The alias and the doubled names are retained

- **WHEN** `homeManagerModules` and `homeModules` are compared, and each scope's two names are compared to each other
- **THEN** the alias holds and each scope's two names name one value
- **AND** the names are retained so that every `imports` line written against the previous surface keeps resolving, which is what makes the collapse a collapse rather than a rename

#### Scenario: A consumption module imports with no flake in the tree

- **WHEN** a NixOS, nix-darwin or home-manager configuration imports `modules/consume/nixos.nix`, `modules/consume/darwin.nix` or `modules/consume/home.nix` by a plain file path, with no flake input naming safix anywhere in that configuration's evaluation
- **THEN** the module evaluates, because it imports nothing beyond itself and reads only its own `safix.*` namespace and the host's own options
- **AND** resolving a secret still requires `safix.lib` to reach the module by some route — set directly, or from `flake.safix.lib`, or from `lib.mkVault` — which is unchanged by this requirement

#### Scenario: No published form names a flake input

- **WHEN** every published module value's import closure is inspected
- **THEN** none of them names any flake input
- **AND** the check that holds this is symmetric over all six published names, where it previously asserted that two of them did name an input and two did not, and its anti-vacuity probe is rebuilt so that a deliberately input-naming fixture still fires it

#### Scenario: The darwin module is published beside the other two

- **WHEN** the flake's outputs are enumerated
- **THEN** `darwinModules.safix` and `darwinModules.default` reach the same consumption file and nothing else in the consumption directory
