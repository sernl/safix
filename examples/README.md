# The worked examples

`examples/plain-nix/fleet.nix` is the fleet every feature of safix is declared in.
`examples/dendritic/` declares that identical fleet again, scattered one declaration per file, and `examples/profiles/` consumes it from a NixOS profile and a home-manager profile.
`examples/quickstart/` is a separate, much smaller fleet: it is what `README.md` is written around, kept apart so that document can stay short and so a feature added to the fleet above does not lengthen it.
`examples/tutorial/` is the tree `docs/tutorials/first-secret.md` builds step by step, kept apart from the quickstart because the lesson takes a different route through the same surface.
Six checks read them: `safix-examples` compares the first two field for field and probes the features they declare, `safix-examples-profiles` evaluates the third, `safix-examples-quickstart` and `safix-readme-snippets` hold the fourth, and `safix-examples-tutorial` and `safix-tutorial-snippets` hold the fifth.

None of these trees uses `safix.toml`; a project without Nix is walked in `docs/tutorials/first-secret-without-nix.md`.

## `plain-nix`

`fleet.nix` declares the whole fleet in one file.
`hooks.nix` declares `onboardingHook` and `enrollHook` directly, beside `lib` rather than inside it.
`entry.nix` is the `--entry` target itself.
It reaches `mkVault` by importing `../../lib`, a plain function of `{ lib }` rather than a flake output, and supplies its own `lib` from `<nixpkgs>`, which `nix eval --file` already resolves through `NIX_PATH`.
No `config.flake`, no `inputs.safix`, no flake-parts and no `builtins.getFlake` appear in it.

```console
$ safix --entry examples/plain-nix/entry.nix list
```

Export `SAFIX_ENTRY=examples/plain-nix/entry.nix` to drop the flag from every later invocation.
Every verb behaves identically under `--entry` as against a flake; `generate` additionally needs `--nixpkgs <flake-ref>` or `SAFIX_NIXPKGS`, because the generator sandbox resolves its tools through a flake regardless of how the declarations were reached.

Copy this one if your tree has no flake at all, or a flake that does not use flake-parts.

## `dendritic`

A complete flake-parts flake.
`flake.nix` imports `safix.flakeModules.default` and reads its own module directory with `lib.filesystem.listFilesRecursive ./modules`, so adding a declaration is one new file and no import line.
Each file under `modules/` declares exactly one thing and reads no path, no filename and no other file; the module system merges them into the fleet `plain-nix/fleet.nix` declares in one file.

Copy this one if your tree already uses flake-parts, or if you want your declarations spread one per file.

## `profiles`

`nixos.nix` serves the machine `deck` at system scope and `home.nix` serves `alice` at user scope; both bind `safix.lib` to `mkVault` over `../plain-nix/fleet.nix` rather than declaring a fleet of their own.
`relocated.nix` is a fleet-wide overlay merged only for the check's own evaluation: it moves the three storage roots and declares a vault, so the shared fleet stays the readable default the documentation is written against.
`profiles/README.md` says what each of the three files is for.

Copy these if you want a worked example of the `safix.*` consumption surface at either scope.

## `quickstart`

The fleet `README.md` walks a reader through: one person `alice`, one machine `web`, one value she types and one a typed generator mints, both granted onward to the machine and read by grafana as systemd credentials.
`secrets.nix` holds the declarations, `flake.nix` binds them at the flake output `safix.lib` and builds `nixosConfigurations.web` and `homeConfigurations.alice`, and `hosts/web.nix` and `home/alice.nix` are the two profiles.
It also carries what the README leaves to the guides: a template rendering both placeholders with `restartUnits`, which nothing on the host reads, and the workstation rotation timer declared and left off.
The rotation policy is on the typed password, and the generated key carries none, because grafana cannot re-encrypt its data under a new key.

Every region marked `# --8<-- [start:<name>]` in these four files is a block `README.md` quotes verbatim.
Editing one side without the other fails `safix-readme-snippets`, so copy the file into the document rather than retyping it.

Copy this one if you want the shortest complete tree that installs a secret on a host.

## `tutorial`

The tree `docs/tutorials/first-secret.md` ends with: one person `alice`, one machine `web`, a password she types and a key a typed generator mints, both granted to the machine, read by grafana and by alice's own home-manager profile.
`flake.nix` calls `mkVault` over `secrets.nix` once and publishes it as the flake output `safix.lib`, which is what every `safix` command evaluates; `hosts/web.nix` and `home/alice.nix` reach that same output through `safix.flake = inputs.self` rather than calling `mkVault` again.
home-manager arrives as a NixOS module here, where the quickstart builds a standalone `homeConfigurations` output.

Every region marked `# --8<-- [start:<name>]` in these four files is a block the tutorial quotes verbatim, and `safix-tutorial-snippets` fails when the two differ.

Copy this one if you are following the tutorial and want to compare your tree with where it should end.

## What each check reads

`safix-examples` executes `plain-nix/entry.nix` for real, inside a sandbox holding only `examples/plain-nix`, the top-level `lib/` and `modules/flake/safix`.
It reads the dendritic side by evaluating every `.nix` file under `dendritic/modules/` through `lib.evalModules`, discovered by directory rather than listed.
`examples/dendritic/flake.nix` is therefore not evaluated by any check: it names `inputs.safix.url = "path:../.."`, so evaluating it inside the sandbox would resolve this repository's whole input closure a second time with no network.
It is read as text instead, for one assertion: that it contains no `./modules/` path, so the hand list cannot come back and cannot silently shrink.

`safix-examples-profiles` evaluates `profiles/nixos.nix` through a real `nixosSystem` and `profiles/home.nix` through home-manager's own library, and compares what each profile materializes against literals.
It is separate from `safix-examples` because `safix.secrets` is a materialization under a scope rather than a field of the pre-scope projection those two consumers are compared on.

Root-dependent absolute strings are elided to `<example-root>` before the two projections are diffed, because `bridge.clanFlake` and `vault.root` are `lib.types.path` and stringify against each example's own root.
Only those two prefixes are elided; a store path anywhere else is still compared, and a divergence in the tail of such a string still fails.

`safix-examples-quickstart` evaluates `quickstart/hosts/web.nix` through a real `nixosSystem` and `quickstart/home/alice.nix` through home-manager's own library, each reached through its own `imports` line with the two consumption modules standing in for the input.
It holds that both entries materialise at the machine's scope with the audience's own file, mode and restart hooks, that the template renders both placeholders and no plaintext, that the password's placement carries the `quarterly` deadline in seconds and the generated key's carries none, and that the home profile installs no rotation unit while the option is off.
It also reads every `config.assertions` entry of both profiles, which NixOS otherwise consults only when a system is built, and requires none to fail; the host gets a stand-in root file system and boot loader first, the two things a real host's hardware configuration supplies.
`quickstart/flake.nix` is read as text for the same reason `dendritic/flake.nix` is, and the assertion over it is that this one file names the declarations and both profiles.

`safix-readme-snippets` extracts every fenced block of `README.md` whose info string starts with `nix`, resolves the `title="examples/quickstart/<path>"` it must carry to a file or a marked region, strips the marker lines, and diffs the bytes.
An untitled nix block fails naming the README line it opens on.

`safix-examples-tutorial` evaluates `tutorial/flake.nix` itself, by applying its `outputs` function to this repository's own flake and its pinned nixpkgs and home-manager, with `self` tied back to the result.
Nothing is fetched, so unlike the quickstart's `flake.nix` this one is evaluated rather than read as text.
It holds the `safix.lib.placements` row the command reads, the NixOS configuration's `config.safix.secrets`, the grafana credential wiring, the nested home-manager profile's `safix.secrets` and hostname, and, with the same stand-in as the quickstart, that no assertion of the host or of alice's nested profile fails.
`safix-tutorial-snippets` is `safix-readme-snippets` applied to `docs/tutorials/first-secret.md` and `examples/tutorial/`.

## What the examples cover, and what holds each claim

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
| an entry `path`, applied under its own scope | `examples/plain-nix/fleet.nix` | `safix-examples-profiles`' `entryPath` |
| the ownership axis, and its user-scope refusal | `examples/dendritic/modules/services/web.nix` | `safix-examples-profiles`' `ownershipAxis`, `ownershipRefused` |
| the identity surface at both scopes | `examples/profiles/nixos.nix`, `examples/profiles/home.nix` | `safix-examples-profiles`' `identity` |
| the installer surface at both scopes | `examples/profiles/nixos.nix`, `examples/profiles/home.nix` | `safix-examples-profiles`' `installerSurface` |
| relocated storage roots, and a vault | `examples/profiles/relocated.nix` | `safix-examples-profiles`' `relocatedStorage`, `relocatedVault` |
| a template rendering two placeholders, with a restart hook | `examples/quickstart/hosts/web.nix` | `safix-examples-quickstart`' `template` |
| a rotation deadline carried onto a placement | `examples/quickstart/secrets.nix` | `safix-examples-quickstart`' `rotationOnHandSet`, `rotationAbsent` |
| no NixOS assertion of the example host fails, its service's required settings included | `examples/quickstart/hosts/web.nix`, `examples/tutorial/hosts/web.nix` | `safix-examples-quickstart`' `systemAssertions`, `homeAssertions`; `safix-examples-tutorial`' `systemAssertions` |
| the workstation rotation timer, declared and off | `examples/quickstart/home/alice.nix` | `safix-examples-quickstart`' `homeRotation` |
| every nix block of the README | `README.md`, `examples/quickstart/` | `safix-readme-snippets` |
| the declarations bound once, as the flake output the command reads | `examples/tutorial/flake.nix` | `safix-examples-tutorial`' `placement`, `systemSecrets`, `homeSecrets` |
| credentials handed to a service through `LoadCredential`, one set by hand and one minted by a typed generator | `examples/tutorial/hosts/web.nix`, `examples/tutorial/secrets.nix` | `safix-examples-tutorial`' `service`, `systemSecrets` |
| every nix block of the tutorial | `docs/tutorials/first-secret.md`, `examples/tutorial/` | `safix-tutorial-snippets` |

Every dendritic file above has a counterpart block in `examples/plain-nix/fleet.nix`: a feature added to one side and not the other fails `safix-examples`, which is the check working.
