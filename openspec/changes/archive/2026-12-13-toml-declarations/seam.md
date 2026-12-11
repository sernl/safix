# The resolver seam

This file is the contract the other changes in this set cite.
It names the attribute set both resolvers emit, the JSON shape of each attribute, how the runtime chooses a declaration source, the parsed model of `safix.toml`, and the refusal codes this change adds.
design.md gives the reasons; this file gives the names.

## Two resolvers, one projection

The runtime reads declarations only through the attributes of `crate::nix::Attribute`.
Under a Nix source each attribute is one `nix eval` of `safix.lib.<attribute>`, as today.
Under a declaration-file source the same attribute is answered by `safix_core::declaration_file::resolve`, with no subprocess.
Every consumer in `safix-core` reads a value through `Workspace`, so no consumer learns which resolver answered.

The Nix resolver stays the reference.
A Nix consumer reads the same file with `flake.safix.declarationFile = ./safix.toml;`, which translates it with `builtins.fromTOML` into ordinary `flake.safix.*` definitions.
The check `safix-declaration-file-agreement` compares the two resolvers attribute by attribute over a fixture corpus (design.md, "Two resolvers that agree").

## Choosing a declaration source

In this order, first match wins:

1. `--entry <path>` or `SAFIX_ENTRY=<path>`.
   A path whose file name ends in `.toml` is a declaration file, resolved in Rust.
   Any other path is a nix entry file, as today.
2. A file named `safix.toml` in the working directory or a parent, searching no higher than the repository root.
   Found at the repository root, it is the source and is resolved in Rust, unless it sets `[project] resolver = "nix"`, in which case step 3 applies.
   Found below the repository root, it is refused with `safix::declaration_not_at_root`.
3. The repository's flake, as today.

A repository with a `flake.nix` and no `safix.toml` behaves exactly as it does now.

## Attributes and their values under the Rust resolver

Every attribute keeps its name and its JSON shape (`crates/safix-core/src/model.rs`).
Under the Rust resolver:

| Attribute | Value |
| --- | --- |
| `safix.lib.placements` | Computed: `user -> name -> placement`, every field as the reference resolver emits it |
| `safix.lib.audiences` | Computed |
| `safix.lib.governedFiles` | Computed; `extra` is always `[]` |
| `safix.lib.recipients` | Computed, people only |
| `safix.lib.delegation` | `{ managers = {}; managedBy = {}; groups = {}; subjects = [every user, sorted]; }` |
| `safix.lib.policyText` | Computed, byte-identical to the reference; its header names `safix.toml` when a declaration file is in play, under either resolver |
| `safix.lib.generatorPlan` | `{ order = []; outputs = {}; inputs = {}; }` for every user in this change, because no `safix.toml` declaration yields a generator; `builtin-generators` ports the plan computation when typed generation lands |
| `safix.lib.nameRegex` | `[a-z0-9][a-z0-9_-]*` |
| `safix.lib.bridge` | `{ clanFlake = null; mappings = []; }` |
| `safix.lib.keepassxc` | `{ database = null; group = "safix"; yubikey = null; keyFile = null; mappings = []; }` |
| `safix.lib.pass` | `{ store = "~/.password-store"; mappings = []; }` |
| `safix.lib.bitwarden` | `{ server = null; mappings = []; }` |
| `safix.lib.onepassword` | `{ account = null; mappings = []; }` |
| `safix.onboardingHook` | `null` |
| `safix.enrollHook` | `null` |
| `safix.lib.subjects` | `{ machines = {}; services = {}; groups = {}; }` |
| `safix.lib.rotation` | Computed |
| `safix.lib.vaultDeclared` | `false` |
| `safix.lib.vaultCreationRulesText` | `null` |
| `safix.lib.contract` | New, below |
| `safix.lib.requireReason` | Added by `reason-and-audit-log`, not by this change; once it lands, both resolvers fill it from `[project] require_reason` (`true` -> `"always"`, `false` -> `"never"`, `"agents"` -> `"agents"`, absent -> `"never"`); until then this change refuses `require_reason` by name |

The empty records are the values the reference resolver gives a declaration that declares none of them; the agreement check pins them.

## The new attribute `safix.lib.contract`

The application-facing contract: what each profile requires and how each value is delivered.
Every consumer of a secretspec field reads it here and nowhere else.

```json
{
  "project": { "name": "web-api", "revision": "1.0" },
  "profiles": {
    "<profile>": {
      "<entry>": {
        "placement": "<entry> | <entry>--<profile> | null",
        "holders": ["<user>"],
        "variable": "DATABASE_URL",
        "description": "string | null",
        "required": true,
        "presence": { "atLeastOne": ["<group>"], "exactlyOne": ["<group>"] },
        "default": "string | null",
        "type": "string | null",
        "generate": "null | true | { ...options }",
        "asPath": false,
        "composed": "string | null",
        "encoding": "null | base64 | base64url | hex",
        "extract": "null | { format: json | ini, pointer: string, from: <entry> | null }"
      }
    }
  },
  "scopes": { "<scope>": ["<entry>"] }
}
```

- `project` is `null`, and `profiles` and `scopes` are `{}`, when no declaration file is in play.
  The runtime then treats every placement as deliverable with `variable` derived from its name and `required = true`; the defaults of the delivery fields in that case are `process-delivery`'s to define.
- `placement` is the key under `safix.lib.placements.<user>` that holds this profile's value: the entry name in profile `default`, `<entry>--<profile>` in any other.
  It is `null` for an entry whose value is derived rather than stored (`composed`, or `extract` with `from`).
- `holders` is every user whose placements carry `placement`, sorted; empty when `placement` is `null`.
- `required` is the effective boolean after secretspec's rules (`false` when a `default` or a presence group is declared and `required` is not).
- Keys are camelCase in the projection and snake_case in `safix.toml`, as every other attribute is camelCase in the projection.
- Entry names in `scopes`, `extract.from` and `composed` references are already normalized to entry names; `composed` keeps the `${VARIABLE}` spelling the operator wrote, and the resolver has checked every reference.

## Names

- A key under `[profiles.<profile>]` is either env-shaped, `[A-Z][A-Z0-9_]*`, or safix-shaped, `[a-z0-9][a-z0-9_-]*`.
  Any other key is refused with `safix::declaration_invalid`.
- An env-shaped key's entry name is its lowercase form (`DATABASE_URL` -> `database_url`) and its variable is the key verbatim.
- A safix-shaped key's entry name is the key and its variable is its uppercase form with `-` written `_` (`db-url` -> `DB_URL`).
- An entry name may not contain `--` and may not end in `-`, because `--` separates an entry from a profile in a placement name.
- Profile names and scope names are `[a-z0-9][a-z0-9_-]*`.
- A declaration may set `variable = "<name>"`, matching `[A-Za-z_][A-Za-z0-9_]*`, which replaces the derived variable; this is how a variable that is not env-shaped, such as `NodeEnv`, is declared.
- Two keys reaching one entry name, or one variable, are refused with `safix::declaration_name_collision`.
- Verbs take entry names, never variables.

## Profiles

- The selected profile is `--profile <name>`, else `SAFIX_PROFILE`, else `default`.
- `Workspace::profile()` returns it; `Workspace::resolve_in_profile(user, entry)` returns the placement `contract.profiles.<profile>.<entry>.placement` names.
- `Workspace::declaration_source()` returns `DeclarationSource::Flake { root }`, `NixEntry { path }` or `DeclarationFile { path }`; the selection and the source are runtime facts and are not in the projection.
- A profile the contract does not declare is refused with `safix::unknown_profile`; with no declaration file, only `default` exists.

## The parsed model

`safix_core::declaration_file`:

- `parse(text: &str) -> Result<DeclarationFile>`: TOML syntax, vocabulary, refusals and name normalization; no I/O; `extends` paths are recorded, not followed.
- `load(path: &Path, repository_root: &Path) -> Result<Declarations>`: reads the file, follows `extends` inside `repository_root`, merges, and judges every rule that needs a whole profile.
- `Declarations::from_file(DeclarationFile) -> Result<Declarations>`: the same for one file that extends nothing, with no I/O.
- `resolve(declarations: &Declarations) -> Result<Projection>`: pure.
- `find(start: &Path, repository_root: &Path) -> Result<Option<PathBuf>>`: the `safix.toml` governing `start`.
- `Projection::json(&self, attribute: Attribute) -> serde_json::Value` and `Projection::policy_text(&self) -> &str`.
- `Declarations` exposes `project_name()`, `resolver()`, `users()`, `profiles()`, `entries(profile)` and `scopes()`; everything a consumer reads per declaration is in `safix.lib.contract`, which `Workspace::contract()` returns as `model::Contract`.
- `Declaration` holds every field of the table in `contract` above plus the custody and storage fields (`variable`, `held_by`, `shared_with`, `carried_by`, `shared`, `format`, `sops_key`, `rotation`, `mode`, `owner`, `group`, `needed_for_users`, `restart_units`, `reload_units`).
- The composed-template reader is `declaration_file::composed::parse(&str) -> Result<Vec<Segment>, Malformed>`, `Segment` being `Literal(String)` or `Reference(String)`.
- TOML syntax is read with the `toml_edit` crate, default features off, features `parse` and `serde`.

## Refusal codes

| Code | Variant | Meaning |
| --- | --- | --- |
| `safix::declaration_file_unparsable` | `DeclarationFileUnparsable` | The file is not TOML; names the file, line and column |
| `safix::declaration_field_refused` | `DeclarationFieldRefused` | A field safix does not honour; names the field, its table and the reason (provider vocabulary, or a Nix-only surface) |
| `safix::declaration_invalid` | `DeclarationInvalid` | A rule of the declarations is broken; names the table and the rule |
| `safix::declaration_name_collision` | `DeclarationNameCollision` | Two keys reach one entry name or one variable |
| `safix::declaration_not_at_root` | `DeclarationNotAtRoot` | A `safix.toml` was found below the repository root |
| `safix::declaration_extends_unresolvable` | `DeclarationExtendsUnresolvable` | An `extends` path is missing, leaves the repository, or forms a cycle |
| `safix::unknown_profile` | `UnknownProfile` | The selected profile is not declared; lists the declared ones |
| `safix::needs_nix` | `NeedsNix` | A verb or a declaration needs nix and the source is a declaration file resolved without it; names the verb and the remedy |

## Verbs under the Rust resolver

- `adduser`, `enroll`, `group`, and `rotation set` / `rotation unset` edit nix declarations; they refuse with `safix::needs_nix` before reading or writing anything, and print the `safix.toml` lines that do the same thing by hand.
- `upload` refuses with `safix::needs_nix`: machines are not declarable in `safix.toml`.
- `generate` refuses with `safix::needs_nix` for a generator that runs in the sandbox envelope (any script generator, and `type = "command"` once `builtin-generators` lands); in this change no `safix.toml` declaration yields a generator, so every user's plan is empty.
- `sync` and `audit` run over the empty mirror records and report nothing declared; the tables that would declare a mapping are refused when the file is parsed.
- `install` is unaffected: its whole input is a manifest.
- Every other verb behaves as it does under a Nix source.
