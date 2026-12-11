# Design

## Context

See proposal.md for the probe and the reason for building an endpoint.
Paths prefixed `secretspec/`, `secretspec-ipc/`, `schema/` or `docs/src/` are in the secretspec repository at commit `23ace6d` (release 0.22.0); the pinned nixpkgs (`0bb2eedc`) packages secretspec 0.21.1, which is what every check here runs.

secretspec 0.21 added external providers.
A provider URI whose scheme is not compiled in is resolved through a claim file `<scheme>.secretspec.json` in the user directory (`$XDG_CONFIG_HOME/secretspec/providers.d`, else `$HOME/.config/secretspec/providers.d`) and then the system directory (`/etc/secretspec/providers.d` on Linux, `/Library/Application Support/SecretSpec/providers.d` on macOS) (`secretspec/src/provider/external.rs:240-260,665-700`).
The claim holds an absolute `executable` and an optional `environment` list; it must be a regular non-symlink file under 64 KiB, and the claim, the canonical executable and every ancestor of each must be neither group- nor world-writable (sticky directories excepted) and owned by root or, in the user scope, by the effective uid (`external.rs:316-374,421-520`).
secretspec launches `<executable> provider` with no shell and an environment filtered to a fixed base set (`PATH`, `HOME`, `USER`, `LOGNAME`, locale, `TMPDIR`, `XDG_*`, `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `DISPLAY`, `WAYLAND_DISPLAY`, proxies, certificate paths) plus the names the claim lists (`external.rs:73-160`).

The wire is bounded NDJSON carrying JSON-RPC 2.0: one UTF-8 JSON object per LF-terminated line, at most 1,048,576 JSON bytes before negotiation, strictly increasing integer request ids, a mandatory absolute deadline in `_meta`, and strict rejection of unknown members in request envelopes and `params` (`docs/src/content/docs/reference/ipc-wire.mdx:22-137`).
The provider application is `secretspec.provider` version 1 (`docs/src/content/docs/reference/provider-protocol.mdx`), with its sender schemas in `schema/ipc/v1/provider.schema.json` and `common.schema.json` and its method catalogue in `provider.openrpc.json`.
A provider value is a JSON string (`provider.schema.json`, `GetResult` and `SetParams`); the 0.21 external adapter turns a received string into bytes and refuses to send a non-UTF-8 value on `set` (`external.rs:1611,1713`), so version 1 carries text only between a host and an external provider.
The protocol authenticates no peer (`secretspec-ipc/src/connection.rs:3-4`; `provider-protocol.mdx:927-945`): possession of the pipes is the only credential, and the installed endpoint is the principal for whatever it does next.

On the safix side, `safix get [<user>] <name>` resolves a placement through `Workspace::resolve` (`crates/safix-core/src/workspace.rs:397-427`), refuses a missing file with `Error::NoValueYet`, and decrypts one key with `Sops::decrypt_key` (`crates/safix/src/main.rs:394-426`).
Every sops child gets the pinned program, the identity discovery of `Identities::from_environment` (`crates/safix-core/src/ciphertext.rs:91-132`) and the key-service denial (`crates/safix-core/src/sops/mod.rs:318-334`).
`sops::document::holds_key` judges whether a sops YAML or JSON document holds a key from its plaintext key names without decrypting (`crates/safix-core/src/sops/document.rs:389`).
The packaged command's wrapper `--set-default`s `SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_GPG` and the other tool paths and prefixes `PATH` with the pinned tools (`modules/flake/rust.nix:92-112`).

## Goals / Non-Goals

Goals:

- A secretspec project resolves values from safix custody with the same reach `safix get` has for the same user and repository, and no more.
- Nothing secretspec sends can write, re-encrypt, stamp or delete anything safix governs.
- A mismatch of protocol version, address, profile or project fails loudly with a stable kind, never as a silent miss that lets a fallback provider answer instead of safix by accident.

Non-goals:

- Writes, expiring writes, deletion, cache clearing and write preflight through the protocol.
- Credential brokerage: safix never asks secretspec for anything (`client.credential` is not called).
- secretspec's resolver protocol (`secretspec.resolver`, `secretspec serve`); safix is a provider, not a resolver.
- Binary values over protocol version 1.
- Any secretspec SDK, and any copy of secretspec source text; behaviour was read, not copied.

## What plaintext this exposes, and to whom

By design the endpoint writes the decrypted value of a requested entry to its standard output as a JSON string in one frame, to the secretspec process that launched it, which runs as the same user.
From there secretspec delivers it as its own documentation describes (an environment variable of a child, a file with `as_path`, standard output for `secretspec get`), and may keep it in its own cache if the user configured one; those copies are secretspec's and outside safix's custody.
The endpoint decrypts only entries the configured holder holds in an allowed repository, decrypts with the invoking user's own identities, and holds each value in safix's zeroizing `Secret` until the frame is written.
It writes nothing to standard error, no value or entry name appears in any error it sends, and no value is written to disk by safix.
`exists` and `reflect` decrypt nothing.

## Decisions

### Route (1) is documented, route (2) is built, and route (2) is read-only

The probe answered route (1): reads work for keyed YAML and JSON entries with one alias per audience file; writes corrupt custody silently; whole-document formats, raw age and vaults do not work; the pinned tools are not used.
Route (1) is kept as a documented recipe in `docs/guides/secretspec.md`, with the write hazard stated first and the advice to give the alias no write path (secretspec has no read-only flag for `sops://`, so the guide says to never run `secretspec set`, `check` with prompting, or a `generate = true` declaration against it).
Route (2) is worth building despite route (1) because it covers every format and vaults, uses safix's resolution, tools and identities, and refuses writes structurally rather than by advice.
Alternative considered: document route (1) only and close the gap there.
Rejected because the one hazard that matters, a write that silently shadows a governed value, cannot be closed from safix's side while secretspec's own provider holds the file.

### One verb, machine-facing by default

`safix provider` with no further argument is the endpoint, because secretspec invokes `<executable> provider` with nothing after it.
`safix provider register`, `safix provider allow <directory>` and `safix provider revoke <directory>` are operator subcommands.
The endpoint refuses with `safix::provider_on_terminal` when its standard input is a terminal, because secretspec always connects pipes and a person who typed the verb needs to be told what it is for rather than see a process wait for JSON.
Alternative considered: a separate executable `secretspec-provider-safix`, which secretspec's opt-in `PATH` discovery would find.
Rejected because `PATH` discovery is off by default and disabled for privileged callers, and a second executable doubles what the wrapper must pin.

### The provider URI names a holder and nothing else

The URI is `safix://<holder>` or `safix://`; `<holder>` is a name `safix get` accepts as its user argument, and the empty authority takes `Workspace::default_user`.
Any path, query, fragment, user information or port is refused at initialization with `invalid_params`.
The repository is the git repository containing the initialization's `context.base_dir` (the directory of the `secretspec.toml`), found as `Workspace::discover_with` finds it from a working directory; a null `base_dir` is refused at the first operation with `invalid_params`.
It is not refused at initialization because secretspec's own conformance runner initializes with a null `base_dir`, and an endpoint that refused there could not pass the wire cases.
The declaration source is chosen from there by the rules `toml-declarations` defines (`--entry`/`SAFIX_ENTRY`, then `safix.toml`, then the flake).
Alternative considered: carry the repository path or the entry file in the URI.
Rejected because a URI is project-controlled text that secretspec treats as sensitive and never logs, and selecting the repository is already done by where the manifest lives; a second selector could only disagree with the first.

### Convention addresses map through the contract by variable

A convention address `{project, profile, key}` resolves as follows.
The profile selects `safix.lib.contract.profiles.<profile>`; a profile the contract does not declare is refused with `invalid_params`, and with no declaration file only `default` exists, as `toml-declarations` defines.
The project is compared with the contract's `project.name` when a declaration file declares one, and a mismatch is refused with `invalid_params`, so a manifest pointed at the wrong repository fails rather than reading a same-named entry there; with no declared project name the component is not compared.
The key selects the entry whose `variable` equals it exactly; with no declaration file, where the contract is empty, the variable is the one the seam derives from each placement name (uppercase, `-` written `_`), and two entries deriving one variable make the key `conflict`.
The entry's placement in that profile names the value under `safix.lib.placements.<holder>`.
A native address (`ref = { item = "<entry>" }`) names an entry directly, safix-shaped, and is resolved in the session's `context.profile`, else `default`, as the protocol says a native address takes the components it lacks from the session context.
No coordinate beyond `item` is supported, so `supported_coordinates` is empty and any other coordinate is refused with `invalid_params`.
`provider.resolve_address` returns `{ "item": "<entry>" }` for both forms, and every other method resolves through the same function, as the protocol requires.
Alternative considered: match a key to an entry by case-folding and replacing `_` with `-` without consulting the contract.
Rejected because the contract already defines the mapping, including declared `variable` overrides such as `NodeEnv`, and a second mapping would be a second answer to one question.

### What counts as missing, and what is an error

`missing` means the safix declarations do not place a value there: the key or item names no entry in the profile, or names an entry the holder holds but whose ciphertext does not exist yet (`Error::NoValueYet`) or whose key the document does not hold.
Everything else is an error with a stable kind, because the protocol forbids reporting a failure as a miss (`provider-protocol.mdx:506-507`) and because a miss lets secretspec fall through to another provider:

| Condition | safix refusal | Wire kind |
| --- | --- | --- |
| Profile not declared | `safix::unknown_profile` | `invalid_params` |
| Project name differs from the declared one | (no safix code; wire only) | `invalid_params` |
| Unsupported coordinate, malformed address, unparseable URI | (wire only) | `invalid_params` |
| Two entries derive the key's variable | (wire only) | `conflict` |
| Entry declared, holder does not hold it | `safix::unknown_name` | `permission_denied` |
| Derived entry (`composed`, `extract` with `from`), no stored value | (wire only) | `invalid_params` |
| Repository not on the allow list | `safix::provider_root_not_allowed` | `permission_denied` |
| No identity decrypts the document | the decryption refusal `get` raises (no identity source, or sops exit 128) | `permission_denied` |
| Reason required and absent | `safix::reason_required` | `permission_denied` |
| Reason supplied but unusable | `safix::reason_unusable` | `invalid_params` |
| Provider-roots list unsafe | `safix::provider_roots_unsafe` | `permission_denied` |
| Audit log unwritable under `on_failure = "refuse"` | `safix::access_log_unwritable` | `unavailable` |
| Value is not UTF-8 | (wire only) | `operation_failed` |
| Value does not fit the negotiated frame | (wire only) | `message_too_large` |
| Declarations cannot be evaluated, sops missing, other failure | the refusal `get` raises | `operation_failed` |
| Method not advertised | (wire only) | `capability_required` |

The error `message` is the safix refusal code where one exists and otherwise a fixed sentence naming the condition; it never contains an entry name, a path, a value, or a subprocess's stderr, because the protocol forbids backend text on the wire (`provider-protocol.mdx:906-925`).
`error.data` carries `kind` and `retryable`, and `retryable` is true only for `unavailable`.
The mapping is one `match` over `Code` in `provider::response::refusal` that names the codes above and sends every other code to `operation_failed`, the protocol's own catch-all.
Alternative considered: an exhaustive match with no catch-all arm, so a new refusal does not compile until it is mapped.
Rejected because every change that adds a refusal code would then have to edit the provider's mapping, and `operation_failed` with the code as its message is already the right answer for a refusal nobody has classified.
Alternative considered: report a holder who does not hold the entry as `missing`.
Rejected because the declarations say the value exists and is not this holder's; a miss would make secretspec try the next provider and hide a misconfigured URI.

### Methods: four served, the rest refused by omission

`methods` advertises `provider.resolve_address`, `provider.get`, `provider.get_many`, `provider.exists` and `provider.reflect`.
`get_many` resolves every address first, decrypts each distinct document once, and fails the whole batch on any error, as version 1 has no per-item errors.
`exists` answers without decrypting: an entry in its own file exists when the file does, and an entry keyed in a shared YAML or JSON document exists when `holds_key` finds the key in the document's plaintext key names.
It is advertised so that `secretspec check` asks presence without making safix decrypt; without it the host falls back to `get` (`external.rs:1570-1590`).
`reflect` returns, for the requested profile, one declaration per entry the holder holds, keyed by the entry's variable, with `description` (empty when none), `required` and `ref = { item = "<entry>" }`; it never carries `default`, which the protocol forbids and which a safix declaration may hold.
`set`, `set_expiring`, `delete`, `clear`, `check_writable`, `check_deletable` and `describe_write_target` are not advertised, and a request for any of them is answered `capability_required` without touching the repository.
Both persistence fields in the provider metadata are `persist`.
With `persist`, secretspec stores a generated or prompted value through `set`, which fails, so a `generate = true` or prompted declaration against safix fails rather than handing the application a fresh value that is stored nowhere; `ephemeral` would make secretspec return a new random value on every run.
Alternative considered: serve `set` by running safix's own `set` path.
Rejected for now: safix's `set` takes a value from a stream an operator chose, under audience rules the operator reviewed, and records stamps; a write from any manifest the user runs, including one secretspec triggers to persist a prompt or a generated value, would make that review moot.
A later change can add writes behind `check_writable` once there is an answer to who approves them.

### Values cross as text; non-UTF-8 is refused

A found value is sent as the JSON string of its bytes when they are valid UTF-8, with `expires_at_unix_ms: null` (safix knows no validity bound) and no `revision`.
A value that is not valid UTF-8 is refused with `operation_failed`; the endpoint never substitutes replacement characters and never base64-encodes on its own, because the application would receive different bytes from the ones safix holds.
A binary value can still reach a secretspec application if the operator stores it encoded and declares `encoding = "base64"` (or `hex`) on the secretspec side, which decodes after the provider; the guide says so.
`revision` is omitted rather than derived from the ciphertext: a digest of a SOPS document changes on every re-wrap of an unchanged value, which breaks the protocol's "equal tokens imply equal bytes, stable across clients" only in the harmless direction but carries no information the host can use, and the protocol forbids anything derived from the value.

### Protocol version 1 only, strict, and refused otherwise

The endpoint implements `secretspec.provider` version 1 and nothing else.
An initialization whose `protocol` is not `secretspec.provider` or whose `versions` lacks `1` gets `unsupported_version` and the endpoint exits.
Requests are parsed strictly as the wire requires: an unknown envelope or `params` member, a duplicate key, a non-increasing id or an application request before initialization is refused and, where the wire says so, closes the session.
Every integer the endpoint emits is at most 9,007,199,254,740,991 (the 0.22 rule, which 0.21 hosts also accept), and incoming deadlines are accepted in that range.
The endpoint's `server` product is `{ "name": "safix", "version": <crate version> }`, its `limits` are the client's `max_frame_bytes` capped at 1,048,576 and `max_in_flight` of 1, and it answers `rpc.discover` with an OpenRPC document safix writes itself, committed at `schema/secretspec-provider.openrpc.json` and embedded at build time.
How drift is caught: a secretspec release that keeps version 1 and adds a `params` member without a capability is, by secretspec's own rule, a breaking change (`ipc-wire.mdx:130-137`), and the endpoint refuses such a request visibly; a new protocol version is refused at initialization; the conformance and VM checks below run against whatever secretspec the pinned nixpkgs carries, so a lock bump that moves secretspec reruns them.
Alternative considered: depend on the `secretspec-ipc` crate for framing and types.
Rejected because it is a second implementation of concerns safix must audit anyway, brings tokio features and dependencies `deny.toml` does not admit today, and couples safix's release to secretspec's monthly ones; the wire layer is small, closed and fuzzable (see `fuzz-parsers`).

### The session loop is sequential, and cancellation stops the wait, not the child

A reader thread moves bytes from standard input into an event queue, the calling thread decodes them with a bounded incremental decoder and owns the writer, and one worker answers one request at a time, which `max_in_flight: 1` makes the contract.
Because the reader stays live while the worker runs, `rpc.cancel`, a deadline and EOF are seen mid-operation; the calling thread makes the one terminal transition for a request, so a result, a cancellation and a deadline cannot both be written.
`rpc.cancel` is answered `cancelled` at once, and a deadline that passes during an operation is answered `deadline_exceeded` at once; a request whose deadline has already passed is answered `deadline_exceeded` without starting.
The worker finishes the decryption it is in, and its result is discarded when it arrives, dropped through `Secret` and wiped buffers.
The in-flight sops or age child is not killed: the drivers the endpoint shares with `safix get` own their children and expose no handle to stop one, and changing them for this is outside this change.
The wire permits this (cancellation and deadlines stop waiting and do not promise rollback, `ipc-wire.mdx` "Cancellation and terminal responses"), and a read has nothing left to protect once its result is discarded.
EOF or `rpc.shutdown` ends the session at once, and the process exits with the worker's child, if any, left to finish against a closed pipe.
Children get a null standard input, and the endpoint redirects its own standard error to `/dev/null` at start, so no child's text can reach it.
No new crate is needed: `std::thread`, `std::sync::mpsc` and `std::process` cover it, and `serde_json` is already a dependency of `safix-core`.
Alternative considered: the tokio runtime `safix-core` already links for `fix --yes`.
Rejected because the features it enables are the three that fan-out needs, and the endpoint needs neither concurrency nor async I/O at an in-flight limit of one.

### Declarations load lazily, at the first operation

Initialization validates the URI and returns.
The first operation checks `base_dir`, then the allow list against the root git reports for it, before any declaration is evaluated, and only then loads the declarations.
The first operation evaluates the declarations once for the session; `resolve_address` may be that first operation, which is naming rather than reading the store, as the protocol requires.
Initialization stays inside secretspec's 10-second startup bound (`external.rs:32`) even when a flake evaluation is cold; a cold evaluation longer than the 30-second operation bound (`external.rs:33`) is answered `deadline_exceeded`, and the guide names the remedy (a warm evaluation cache, or a `safix.toml` resolved without nix).

### Trust boundary: the user, the repository, and the claim

The endpoint runs as the user who ran secretspec and decrypts with that user's identities, found exactly as `safix get` finds them.
It authenticates no caller: anything that can launch it with the user's privileges can already run `safix get`, so the endpoint adds no reach to that user.
It does add one route a cloned repository could take: a `secretspec.toml` naming `safix://` makes secretspec start the endpoint against that repository.
The endpoint therefore serves only repositories on a list the user keeps, `$XDG_CONFIG_HOME/safix/provider-roots` (else `$HOME/.config/safix/provider-roots`), one canonical absolute repository root per line, compared exactly.
The file must be a regular non-symlink file owned by the user and not group- or world-writable, and each of its ancestor directories up to the home directory must be a directory owned by the user or root and not group- or world-writable, a root-owned sticky directory such as `/tmp` excepted, else every request is refused with `safix::provider_roots_unsafe`; a repository not on it is refused with `safix::provider_root_not_allowed` before anything is evaluated.
`safix provider allow` and `revoke` edit it atomically; nothing a repository contains can add to it.
The claim's `environment` list names exactly what the endpoint reads beyond secretspec's base set: the identity locators `SOPS_AGE_KEY_FILE`, `SAFIX_AGE_KEY_FILE`, `SAFIX_AGE_SSH_KEY_PATHS`, `GNUPGHOME` and `SAFIX_GNUPGHOME`; the declaration selectors `SAFIX_ENTRY` and `SAFIX_PROFILE`; `SAFIX_REASON`; and the agent-detection names `reason-and-audit-log` exports as `access::agent::VARIABLES`, read from that constant so the two lists cannot drift.
It deliberately omits `SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_GPG`, `SAFIX_GIT`, `SAFIX_NIX` and every other tool override, so the wrapper's pinned defaults always apply inside a secretspec session whatever the caller's environment says.
Installing a claim means: every secretspec process the user runs may start this executable for any manifest naming `safix://`; the user claim is the user's choice, and a system claim installed by the NixOS module extends that to every user of the host, each still limited to their own identities and their own allow list.
Alternative considered: no allow list, trusting secretspec's position that a manifest is code the user chose to run.
Rejected because safix's guarantee is that the repository's declarations and recipients are the policy, and a repository the user merely cloned has not been chosen as one; the cost is one `safix provider allow` per repository.

### Claim installation

`safix provider register` writes `<user claim directory>/safix.secretspec.json` as a regular file, mode `0644`, naming as `executable` the path the command was invoked through after resolving it to an absolute path but before canonicalizing, so a claim written through `~/.nix-profile/bin/safix` or `/run/current-system/sw/bin/safix` follows upgrades while secretspec still checks the canonical store path it resolves to.
It refuses with `safix::provider_claim_conflict` when a claim exists naming a different executable or environment, and changes nothing.
The NixOS module gains `safix.secretspecProvider.enable`, which installs the system claim with `environment.etc` and `mode = "0444"`, because the default `environment.etc` entry is a symlink into the store and secretspec refuses a symlinked claim.
The home-manager module gains the same option, which writes the user claim from an activation step as a regular file, because `xdg.configFile` places a symlink.
Both modules build the claim by running the packaged `safix provider register` under `exec -a <stable path>`, so the module's claim and the hand-written one are byte-identical and an identical claim is never a conflict.
On macOS the home-manager option writes `~/Library/Application Support/SecretSpec/providers.d/safix.secretspec.json`; a system claim under `/Library/Application Support/SecretSpec/providers.d` from the nix-darwin module is left to a later change, since `environment.etc` does not reach `/Library`.

### Reason and audit

Every value read the endpoint serves is a read in the sense of `reason-and-audit-log`.
The reason is `context.reason` from initialization when non-null (`reason_source = "protocol"`), else `SAFIX_REASON` (`"environment"`), validated by that change's `access::reason::validate`; the requirement is `access::reason::require(access::reason::effective(user, repository), detected, supplied)`.
A refused reason answers `permission_denied` and appends a `refused` record with `safix::reason_required`.
Before each decryption the endpoint appends one record with `verb = "provider"` and `mode = "named"`, one per entry, including within `get_many`; if the append fails under `on_failure = "refuse"`, that read is refused with `unavailable` before decrypting.
`exists`, `reflect` and `resolve_address` decrypt nothing and append nothing.

### Verification without a network

Three layers, each with a severity drill.
The checks live in `modules/flake/checks/secretspec-provider.nix`; layer 1 runs out of the integration build as the other per-file checks do.

1. Endpoint tests over literal frames, `crates/safix/tests/secretspec_provider.rs`, using the existing harness with real sops and age and the sops spy, drive `safix provider` as a child and compare each response with a literal.
   They cover the refusals table, a URI with a query, a null `base_dir`, the allow list and an unsafe list, writes refused with the repository unchanged, `exists` without a decryption (the spy records no `decrypt`), one decryption per document in `get_many`, the access log and the reason, and a canary never appearing in an error or on standard error.
   Strict parsing, version refusal, the frame limits, non-UTF-8 refusal and the session's terminal transitions are unit tests over recorded frames in `provider::{frame, request, response, session}`, which run without sops.
2. The conformance runner's transport-only cases.
   The pinned nixpkgs packages secretspec 0.21.1, new enough, but its package builds only the `secretspec` crate; the runner `secretspec-ipc-conformance` is `publish = false` in secretspec's workspace.
   A flake input `secretspec-src` (`flake = false`) pinned to the tag of the release nixpkgs packages (`v0.21.1` today) builds the runner from its own `Cargo.lock`, and the check `safix-secretspec-conformance` runs `run provider-endpoint ipc-provider-conformance-driver --implementation endpoint --endpoint <safix> --profile <ours>` with a profile this repository writes (scheme `safix`, URI `safix://alice`, the five served methods, arguments `provider`, and a replacement environment of `HOME` and `PATH` only).
   A transport-only profile runs only the wire cases, which never reach a read, so no fixture repository or identity is needed.
   The runner launches the endpoint directly, so claim discovery is not involved and the check runs in the build sandbox.
   Its tag must move with nixpkgs' secretspec; an evaluation assertion compares the workspace version in the input's `Cargo.toml` with `pkgs.secretspec.version` and fails the check when they differ.
   The runner finds its cases through a path fixed at compile time beside its manifest, so the build rewrites that path to the source input in the store.
3. A NixOS VM test, `safix-secretspec-provider-vm` (Linux), because claim discovery walks every ancestor of the claim and the executable and the build sandbox's `/` belongs to the overflow uid, which secretspec's own tests work around with an injected policy (`external.rs:2466-2500`) that the CLI cannot take.
   The VM enables `safix.secretspecProvider` in the NixOS module, gives a normal user an age identity and a fixture repository on the allow list, built by the safix under test from a `safix.toml`, and runs the pinned `secretspec` as that user: `check`, `get` by convention, `get` of a `ref` item, `run -- printenv`, a key declared only in secretspec (not found), `set` (refused, every tracked file and `HEAD` unchanged), and the same manifest in a repository not on the allow list (refused).
   safix's access log is asserted to carry the provider records with the reason secretspec passed, and no canary value.

This repository's stand-in approach for `bw` and `op` (`crates/safix/tests/support/bw-stub.rs`, `op-stub.rs`, stated in `modules/flake/checks/bitwarden.nix`) is not needed here: secretspec runs offline, and the real pinned binary is the host in layer 3.
Its limit applies in the other direction only: the checks prove interoperation with the secretspec nixpkgs packages, not with a newer upstream release, until the lock moves.
Alternative considered: copy the conformance cases into this repository.
Rejected by the licence decision: behaviour is read from secretspec, no text is copied, and an input pinned to a release reads the canonical cases where they live.

## Risks / Trade-offs

- [The conformance runner's first build compiles secretspec's workspace without its default providers, which may take several minutes uncached.] → The check is separate from the endpoint tests, so its cost is paid once per lock bump; the implementer measures and records the time in the check's header.
- [secretspec ships monthly and may change version 1 strictly additively under capabilities, or move to version 2.] → Additive capability-gated changes need nothing from safix; a version 2 host that still offers version 1 keeps working; a host that drops version 1 is refused with `unsupported_version`, which secretspec reports.
- [A cold flake evaluation can exceed secretspec's 30-second operation bound.] → The guide names the remedy; `safix.toml` avoids nix entirely.
- [Hardware identities: a PIN prompt has no terminal inside a session (the endpoint's standard streams are pipes, so `configure_pinentry` finds no `GPG_TTY`).] → A graphical pinentry reached through `DISPLAY` or `WAYLAND_DISPLAY` works, as does a touch-only card; a terminal-only prompt fails and is answered `permission_denied` because the decryption found no usable identity. The guide states this.
- [The allow list is one more step for every repository.] → `safix provider allow` with no argument is not accepted; the directory is named, so the step is deliberate.
- [secretspec may cache values it received.] → That copy is secretspec's, configured by the user; the guide says safix's custody ends at the frame.

## Migration Plan

Additive.
No existing verb, file or option changes behaviour; `provider` is a new word in the closed verb set.
Rollback is removing the claim file and the allow list; nothing in a repository refers to either.

## Depends on

- `toml-declarations`: `Workspace::profile`, `Workspace::resolve_in_profile`, `safix.lib.contract` with `project`, `profiles.<profile>.<entry>.{placement,holders,variable,description,required}`, the variable derivation for a flake source, `safix::unknown_profile`, and the declaration-source order (`openspec/changes/toml-declarations/seam.md`).
- `reason-and-audit-log`: `Access::begin` with `access::Verb::Provider` and `Supplied::protocol`, which settles the reason (falling back to `SAFIX_REASON`), applies the effective level and appends the `refused` record, and `Access::record` with `access::Mode::Named` before each decryption; `access::VARIABLES`; the record fields `verb`, `mode`, `reason_source`; and the codes `safix::reason_required` and `safix::access_log_unwritable`.
- `fuzz-parsers`: the decoded enum also carries `Request::InvalidInitialize`, an `rpc.initialize` whose parameters are refused, because before initialization that refusal closes the session where an application request's would not; fuzz targets for `provider::frame::FrameDecoder::push` and `provider::request::Request::decode`, whose signatures this change fixed in reply to that change's author: `FrameDecoder::new(limit) -> Result<Self, ProtocolError>`, `push(&mut self, &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, ProtocolError>`, incremental, limit 1,048,576 until `set_limit` lowers it after initialization; `Request::decode(&[u8]) -> Result<Request, ProtocolError>` into a closed enum.
- `machine-readable-output`: assumed to own `schema/`; this change adds `schema/secretspec-provider.openrpc.json` there and needs no other file in it.
- `add-darwin-module`: the darwin module that would carry `safix.secretspecProvider.enable` for macOS's system claim path; not added here.
- `process-delivery`: `deliver::deliverable_in(workspace, user, profile)`, which this change split out of `deliver::deliverable` so an address can name its profile per request; `deliverable` calls it with the workspace's profile and is otherwise unchanged.

## Open Questions

- Whether a later change should serve `set` with an approval step; deferred until there is an answer to who approves a write a manifest triggers.
