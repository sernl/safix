# The examples

Every tree here is evaluated, built or run by a check of this repository.
The samples the documentation quotes sit alongside lesson trees and fixtures.

| tree | for | quoted by | held by |
|---|---|---|---|
| `nixos/` | NixOS, a plain flake | — | `safix-examples-audiences`, `safix-example-walk-nixos` |
| `nixos-dendritic/` | NixOS with flake-parts, every file a module, loaded with import-tree | `docs/guides/flake-parts.md` | `safix-examples-audiences`, `safix-example-walk-nixos-dendritic`, `safix-guide-flake-parts-snippets` |
| `home-manager/` | home-manager, standalone on any Linux and as a NixOS module | — | `safix-examples-audiences`, `safix-example-walk-home-manager` |
| `without-nix/` | the command alone, with `safix.toml` | `README.md`, `docs/tutorials/start.md`, `docs/tutorials/first-secret-without-nix.md`, `docs/guides/onboarding-an-existing-project.md` | `safix-example-without-nix`, `safix-examples-audiences`, `safix-readme-snippets`, `safix-tutorial-start-snippets`, `safix-tutorial-without-nix-snippets`, `safix-guide-onboarding-snippets` |
| `migrating-from-agenix/` | agenix's example repository, migrated into declared entries | `docs/guides/migrating-from-sops-nix-and-agenix.md` | `safix-example-walk-migrating-from-agenix`, `safix-guide-migrating-snippets` |
| `nix-darwin/` | a Mac | `docs/guides/nix-darwin.md` | `safix-darwin-module`, `safix-nix-darwin-snippets`, `safix-example-walk-nix-darwin` |
| `system-manager/` | a Linux host running System Manager | `docs/guides/system-manager.md` | `safix-guide-system-manager-snippets`, `modules/flake/checks/system-manager/ubuntu.sh` |
| `tutorial/` | the tree `docs/tutorials/first-secret.md` builds | that tutorial | `safix-examples-tutorial`, `safix-tutorial-snippets` |
| `services/` | grafana reading values as credentials and through a template | `docs/guides/templates-and-services.md` | `safix-examples-services`, `safix-guide-templates-and-services-snippets` |
| `new-host/` | a host declared pending until it has minted its identity | `docs/guides/unattended-hosts.md` | `safix-pending-machine`, `safix-guide-unattended-hosts-snippets` |
| `boot-loader/` | a value the boot loader's installation reads | `docs/guides/templates-and-services.md` | `safix-installer-bootloader`, `safix-guide-templates-and-services-snippets` |
| `plain-nix/`, `dendritic/`, `profiles/` | one fleet declaring every feature, twice, and its two profiles | nothing | `safix-examples`, `safix-examples-profiles` |

A block that quotes a file names it in its title, as `title="examples/nixos/web.nix"`, or names a region of it, as `title="examples/without-nix/walk.sh#init"`.
A region is the lines between `# --8<-- [start:<name>]` and `# --8<-- [end:<name>]`.
The snippet checks compare the block with the file or region byte for byte, and a `console` block's commands with the region's lines, so copy from the file rather than retyping it.

## The samples

`nixos/`, `nixos-dendritic/` and `home-manager/` are flakes whose `safix.url` is `path:../..`, so they build against this checkout.
`safix-examples-audiences` applies each `flake.nix`'s `outputs` to this repository's pinned inputs, with this flake as `safix`, and reads the result.
It forces each NixOS host's `system.build.toplevel.drvPath` and the standalone home profile's `activationPackage.drvPath`, which evaluates every module, assertion and warning.
For that it gives each host a root file system and a boot loader, which a real host's hardware configuration supplies.
It also binds each profile to the same declarations under an empty root with `safix.installer.validate` off, because this repository commits no encrypted file for the installer to read.
It compares the installed path, mode, owner, restart units and encrypted file of each entry, and what the service or `nix.conf` is given.

Each of the three flakes also has a `walk.sh` that takes a fresh copy to an encrypted value.
`safix-example-walk-<sample>` copies the sample, points its `safix` input at this repository's source and locks every input to a copy the flake already holds.
It then runs the walk with an identity minted in the sandbox, and evaluates the installer's manifest with `safix.installer.validate` on, which reads the file the walk encrypted.
It also decrypts that file and compares the value with the one typed.

`without-nix/first-steps.sh` runs the [start page](../docs/tutorials/start.md) with separate homes and a fresh clone.
`without-nix/walk.sh` is the command sequence of the no-Nix tutorial and of the onboarding guide, whose project is `without-nix/shop/`.
`safix-example-without-nix` runs it in the build sandbox against the built command with sops, age and git, answering each prompt on a pseudo-terminal, and fails when any command fails or any check between the quoted regions does.
`safix-examples-audiences` evaluates `without-nix/shop/flake.nix`, the same project read by a plain flake.

## `tutorial` and `services`

`tutorial/` is the tree `docs/tutorials/first-secret.md` ends with: alice, the host `web`, a password she types and a key a typed generator mints, read by grafana and by alice's home-manager profile.
`safix-examples-tutorial` evaluates its `flake.nix` the way the samples' check does.

`services/` is grafana on `web` reading the same two values as systemd credentials, a template rendering both, and the workstation rotation timer declared and left off.
`safix-examples-services` evaluates `hosts/web.nix` through a real `nixosSystem` and `home/alice.nix` through home-manager's library, and reads `flake.nix` as text.

## The fixture fleet

`plain-nix/fleet.nix` declares every feature of the declaration surface in one file, and `dendritic/` declares the same fleet again, one declaration per file.
Neither is a sample to copy: their recipients decrypt nothing and their sync targets do not exist.

`plain-nix/entry.nix` is a `--entry` target with no flake at all.
It reaches `mkVault` by importing `../../lib` and supplies its own `lib` from `<nixpkgs>`, which `nix eval --file` resolves through `NIX_PATH`.

`safix-examples` executes `plain-nix/entry.nix` in a sandbox holding only `examples/plain-nix`, the top-level `lib/` and `modules/flake/safix`.
It reads the dendritic side by evaluating every `.nix` file under `dendritic/modules/` through `lib.evalModules`, then compares the two field for field.
`dendritic/flake.nix` is read as text, for one assertion: that it names no `./modules/` path.
Root-dependent absolute strings are elided to `<example-root>` before the comparison, because `bridge.clanFlake` and `vault.root` stringify against each example's own root.

`profiles/nixos.nix` serves the machine `deck` at system scope and `profiles/home.nix` serves `alice` at user scope, both bound to `plain-nix/fleet.nix`.
`profiles/relocated.nix` moves the three storage roots and declares a vault, merged only for the check's own evaluation.
`safix-examples-profiles` evaluates both profiles and compares what each materializes against literals.

## What the fixtures cover, and what holds each claim

Every row names an assertion.
A feature with no assertion is a gap to close in the check rather than a row to write here.

| feature | declared in | held by |
|---|---|---|
| an organization as a grant audience | `examples/dendritic/modules/users/alice/shared-with-acme.nix` | `coverageProbes.organizationAudience`, `.organizationGrantFile` |
| an `ownerOf.<m>` grant | `examples/dendritic/modules/users/alice/shared-with-owner-of-rack.nix` | `coverageProbes.ownerOfAudience`, `.ownerOfGrantFile` |
| a person's own recovery identity | `examples/dendritic/modules/users/alice/recovery-master.nix` | `coverageProbes.recoveryRecipient` |
| a file no declaration implies | `examples/dendritic/modules/extra-governed.nix` | `coverageProbes.extraGovernedFile` |
| delegation, both consenting sides | `examples/dendritic/modules/organizations/acme-managers.nix`, `…/users/bob/managed-by-acme.nix` | `coverageProbes.delegationManagers`, `.delegationManagedBy` |
| a generator prompt | `examples/dendritic/modules/users/alice/private-prompted-token.nix` | `coverageProbes.generatorPrompt` |
| a chained generator | `examples/dendritic/modules/users/alice/private-derived-token.nix` | `coverageProbes.generatorDependencyEdge` |
| a validation fragment | `examples/dendritic/modules/users/alice/private-validated-token.nix` | `coverageProbes.generatorValidation` |
| a generator that reaches the network | `examples/dendritic/modules/users/alice/private-fetched-token.nix` | `coverageProbes.generatorNetwork` |
| a public output beside a secret one | `examples/dendritic/modules/users/alice/private-wg-key.nix` | `coverageProbes.generatorMultiOutput`, `.publicOutputPath`, `.secretOutputIsNotPublic` |
| a machine, a service and a nested group as subjects | `examples/dendritic/modules/machines/rack.nix`, `…/services/web.nix`, `…/groups/infra.nix` | `coverageProbes.subjectMachines`, `.subjectServices`, `.subjectGroups`, `.nestedGroupMembers` |
| a silo over two groups | `examples/dendritic/modules/silos/corp.nix`, `…/groups/contractors.nix` | `comparedFields.policyText`, `comparedFields.subjects` |
| a clan mapping | `examples/dendritic/modules/sync/clan.nix` | `coverageProbes.bridgeMappings` |
| a keepassxc mapping and its fields | `examples/dendritic/modules/sync/keepassxc.nix` | `coverageProbes.keepassxcMappings`, `.keepassxcFields` |
| a pass mapping, all four fields, one of them an `{ entry = …; }` source | `examples/dendritic/modules/sync/pass.nix` | `coverageProbes.passMappings`, `.passFields` |
| a bitwarden mapping, three literal fields and no tags | `examples/dendritic/modules/sync/bitwarden.nix` | `coverageProbes.bitwardenMappings`, `.bitwardenFields` |
| a 1password mapping, all four fields, one of them an `{ entry = …; }` source | `examples/dendritic/modules/sync/onepassword.nix` | `coverageProbes.onepasswordMappings`, `.onepasswordFields` |
| both hooks, on both sides | `examples/plain-nix/hooks.nix`, `examples/dendritic/modules/hooks.nix` | `hooksAreNotEmpty`, and the hook fields of the field-for-field diff |
| no hand-maintained module list | `examples/dendritic/flake.nix` | `noHandList.offendingLines` |
| an entry `mode`, invisible to the projection | `examples/dendritic/modules/catalogue/deploy-key.nix` | `safix-examples-profiles`' `homeSecrets` |
| a `perHost.<h>.add` adjusting placement | `examples/dendritic/modules/users/alice/per-host-deck-add.nix` | `safix-examples-profiles`' `homeSecrets` |
| an entry `path`, applied under its own scope | `examples/plain-nix/fleet.nix`, `examples/home-manager/secrets.nix` | `safix-examples-profiles`' `entryPath`; `safix-examples-audiences`' `home-manager.*.secrets` |
| the ownership axis, and its user-scope refusal | `examples/dendritic/modules/services/web.nix` | `safix-examples-profiles`' `ownershipAxis`, `ownershipRefused` |
| the identity surface at both scopes | `examples/profiles/nixos.nix`, `examples/profiles/home.nix` | `safix-examples-profiles`' `identity` |
| the installer surface at both scopes | `examples/profiles/nixos.nix`, `examples/profiles/home.nix` | `safix-examples-profiles`' `installerSurface` |
| relocated storage roots, and a vault | `examples/profiles/relocated.nix` | `safix-examples-profiles`' `relocatedStorage`, `relocatedVault` |
| a template rendering two placeholders, with a restart hook | `examples/services/hosts/web.nix` | `safix-examples-services`' `template` |
| a rotation deadline carried onto a placement | `examples/services/secrets.nix` | `safix-examples-services`' `rotationOnHandSet`, `rotationAbsent` |
| no NixOS assertion of the example host fails, its service's required settings included | `examples/services/hosts/web.nix`, `examples/tutorial/hosts/web.nix` | `safix-examples-services`' `systemAssertions`, `homeAssertions`; `safix-examples-tutorial`' `systemAssertions` |
| the workstation rotation timer, declared and off | `examples/services/home/alice.nix` | `safix-examples-services`' `homeRotation` |
| the declarations bound once, as the flake output the command reads | `examples/tutorial/flake.nix` | `safix-examples-tutorial`' `placement`, `systemSecrets`, `homeSecrets` |
| credentials handed to a service through `LoadCredential`, one set by hand and one minted by a typed generator | `examples/tutorial/hosts/web.nix`, `examples/tutorial/secrets.nix` | `safix-examples-tutorial`' `service`, `systemSecrets` |
| a NixOS service reading an installed path, with a restart unit | `examples/nixos/web.nix`, `examples/nixos-dendritic/modules/paperless.nix` | `safix-examples-audiences`' `nixos`, `nixos-dendritic` |
| a host assembled from flake-parts modules loaded by import-tree, with `mkChecks` | `examples/nixos-dendritic/` | `safix-examples-audiences`' `nixos-dendritic.hosts`, `.checks`, `.checksEvaluate` |
| one home profile standalone and inside NixOS | `examples/home-manager/flake.nix` | `safix-examples-audiences`' `home-manager.standalone`, `home-manager.nixos` |
| `init`, `import`, `run`, `check`, `set` and `log` with no Nix | `examples/without-nix/walk.sh` | `safix-example-without-nix` |

Every dendritic file in the first rows has a counterpart block in `examples/plain-nix/fleet.nix`: a feature added to one side and not the other fails `safix-examples`, which is the check working.
