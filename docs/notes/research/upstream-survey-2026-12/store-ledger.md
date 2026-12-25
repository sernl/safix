# secretspec store ledger

This note lists every provider secretspec v0.22.0 registers, with what an implementer of a safix sync target for that store needs to know.
It was written on 2026-12-24.

## Sources and how to read the entries

The provider list comes from secretspec's source at tag `v0.22.0`, extracted with `git archive v0.22.0` from `~/ghq/github.com/cachix/secretspec`, because that checkout's working tree is on `main`, 12 commits past the tag.
Between the tag and `main`, `secretspec/src/provider/` differs by one line in `bw.rs` (`git diff --stat v0.22.0 main -- secretspec/src/provider`).
Source citations below are paths under `secretspec/src/provider/` at that tag unless stated otherwise.

Tool documentation was fetched on 2026-12-24.
Where a page names no version, the entry says so and gives the branch or the fetch date instead.
nixpkgs facts come from `nix eval --raw --inputs-from /home/sernl/projects/nix-workspace/safix nixpkgs#<attr>.version` and the same evaluation of `meta.license`; nothing was built.

Each entry gives:

- the scheme or schemes secretspec registers;
- what secretspec calls to reach the store;
- how secretspec moves a value on write and on read;
- the write channel the tool itself documents;
- how an item is addressed, and whether the item can carry safix's last-agreement record (safix keeps it on the item where the store has a hidden field, otherwise in a companion entry: `docs/guides/syncing-password-managers.md:59-64`);
- what authentication state is needed and whether it can be set up without a network;
- an offline stand-in, with its nixpkgs attribute and evaluated version;
- licence, and whether nixpkgs marks the package unfree;
- what safix has today;
- a class.

The classes are:

- **A**: can be built and tested for real offline.
- **B**: can be built against a documented interface and tested only through a stub.
- **C**: no safe value channel in at least one direction; the entry names the direction.
- **D**: not a value store in safix's sense; the entry names what in safix covers it.
- **E**: not established.

safix's own channel rule, which the C class measures against: every value crosses to and from a store on standard input and a pipe, never in an argument vector, with one stated exception for the Bitwarden session key in a child's environment (`docs/reference/cli/password-managers.md:17-18`).
safix also reads both sides of a mapping before writing either (`docs/guides/syncing-password-managers.md:55`).

## The count

`secretspec/src/provider/` at v0.22.0 holds 34 provider registrations: 34 files invoke `crate::register_provider!` outside `tests.rs` and `macros.rs` (`grep -rln "register_provider!"`).
Twenty-one of them take their metadata from `catalog.rs`, and `disabled.rs:18-59` registers a stand-in for each of those 21 when its Cargo feature is off, so a build with fewer features still knows all 34 names.
The other files (`tests.rs:154-534`) register test-only schemes such as `memtest` and `failwrite`, which are not providers.

The survey note says secretspec lists 36 built-in providers (`secretspec.md:121`), citing `docs/src/content/docs/reference/providers.mdx:864-899`.
Those 36 lines are a table header, its separator and 34 rows, so the source and the documentation agree on 34, and the figure 36 in the survey note is wrong.

Three registrations carry more than one scheme:

- `onepassword` registers `onepassword`, `onepassword+token` and `op` (`onepassword.rs:455-460`); the scheme `1password` is refused with a message pointing to `onepassword` (`registry.rs:109-111`).
- `kubernetes` registers `k8s+configmap` and `k8s+secret` (`catalog.rs:183-185`).
- Every other registration has exactly one scheme.

The pre-release scheme `flyctl` was renamed `fly` and is not registered; its page is hidden and redirects readers (`docs/src/content/docs/providers/flyctl.mdx:1-20`).

## Local stores

### keyring

- Scheme: `keyring` (`keyring.rs:192-195`, `catalog.rs:174-176`).
- Reached through: the `keyring` crate 4.1.6 in process (`keyring.rs:4`; workspace `Cargo.toml` pins `keyring = "4.1.6"`), which on Linux speaks the Secret Service D-Bus interface; `Entry::new(service, account)` then `get_secret` and `set_secret` (`keyring.rs:44-87`, `350-381`).
- secretspec value path: in process in both directions, inside a D-Bus message to the Secret Service daemon.
- Tool's own write channel: `secret-tool store` reads the value from standard input until EOF when it is piped (libsecret-tools 0.21.8.2 man page, https://manpages.debian.org/unstable/libsecret-tools/secret-tool.1.en.html).
- Addressing: a service string, default `secretspec/{project}/{profile}/{key}` (`keyring.rs:212-225`), and an account, default the operating-system user name (`keyring.rs:243`).
- Last-agreement record: a Secret Service item has a label and arbitrary attribute pairs (same man page), so an attribute could hold it; the `keyring` crate exposes only service and account, so through that crate it would be a companion entry.
- Authentication: an unlocked local collection; no network.
- Offline stand-in: `gnome-keyring` 50.0, `oo7-server` 0.6.0, `pass-secret-service` 0-unstable-2026-07-15; `libsecret` 0.21.7 supplies `secret-tool`.
- Licence: libsecret LGPL-2.1-or-later, gnome-keyring LGPL-2.1-or-later and GPL-2.0-or-later, oo7-server MIT; none unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### kdbx

- Scheme: `kdbx` (`kdbx.rs:124-127`, `catalog.rs:155-157`).
- Reached through: the `keepass` crate in process (`kdbx.rs:12-14`), which can save KDBX 4 only (`kdbx.rs:118`).
- secretspec value path: in process; the database file is opened and rewritten directly (`kdbx.rs:161`, `307`).
- Tool's own write channel: safix's existing target uses `keepassxc-cli`, value on standard input, with declared literal fields in the argument vector and fields sourced from another entry refused (`crates/safix-core/src/store.rs:1-10`).
- Addressing: group path and title, default `secretspec/{project}/{profile}/{key}`, field `Password` or a named field (`kdbx.rs:1-6`, `22`).
- Last-agreement record: KDBX has custom attributes, but `keepassxc-cli` cannot write one on any verb (`crates/safix-core/src/onepassword.rs:80`), so safix uses a companion entry.
- Authentication: database password or key file; no network.
- Offline stand-in: the real tool, `keepassxc` 2.8.0.
- Licence: GPL-2.0-or-later; not unfree.
- safix today: a sync target, `crates/safix-core/src/store.rs`.
- Class: A.

### pass

- Scheme: `pass` (`pass.rs:79-84`).
- Reached through: the `pass` CLI: `show <name>`, `insert -m -f <name>`, `rm -f <name>` (`pass.rs:115`, `195-196`, `251`, `307`).
- secretspec value path: write on standard input followed by a newline (`pass.rs:251-283`); read from standard output of `pass show`.
- Tool's own write channel: `pass insert` reads the new password from standard input (`man/pass.1` on the `master` branch of https://github.com/zx2c4/password-store, fetched because git.zx2c4.com returned 502).
- Addressing: path in the store, default `secretspec/{project}/{profile}/{key}`.
- Last-agreement record: lines after the first in the entry body; safix's target writes a trailing block of fields on one pipe (`docs/guides/syncing-password-managers.md:185-189`).
- Authentication: the GPG key named by `.gpg-id`; no network.
- Offline stand-in: the real tool, `pass` 1.7.4.
- Licence: GPL-2.0-or-later; not unfree.
- safix today: a sync target, `crates/safix-core/src/pass.rs`.
- Class: A.

### gopass

- Scheme: `gopass` (`gopass.rs:76-81`).
- Reached through: the `gopass` CLI: `show -y -o <name>`, `cat <name>`, `insert -m -f <name>`, `rm -f <name>` (`gopass.rs:111`, `174-199`, `252-293`, `325`).
- secretspec value path: write on standard input, through `insert -m -f` for a value that is one password line and through `cat` for anything else, which gopass stores as a binary entry (`gopass.rs:252-293`); read from standard output.
- Tool's own write channel: `gopass insert` reads data from standard input (https://github.com/gopasspw/gopass/blob/master/docs/commands/insert.md, `master` branch); `gopass insert entry key` changes one key of an entry.
- Addressing: path in the store.
- Last-agreement record: gopass entries carry key-value lines after the password, which `insert entry key` writes, so it fits on the item.
- Authentication: GPG or age key; no network.
- Offline stand-in: the real tool, `gopass` 1.17.4.
- Licence: MIT; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### sops

- Scheme: `sops` (`sops/mod.rs:45-48`, `catalog.rs:224-226`).
- Reached through: the `sops` CLI: `decrypt`, `set --value-stdin <file> <path>`, `unset <file> <path>`, `encrypt --filename-override` (`sops/mod.rs:157`, `540-569`).
- secretspec value path: write on standard input to `sops set --value-stdin`, applied to a ciphertext copy in a temporary file beside the target, which then replaces it; a new file starts from an empty skeleton (`sops/mod.rs:518-610`); read from standard output of `sops decrypt`.
- Tool's own write channel: `set --value-stdin` and `set --value-file`, both described as avoiding leaking secrets in process listings (`cmd/sops/main.go:1509-1515` in `~/ghq/github.com/getsops/sops` at `v3.13.3-177-g104b8cd46`).
- Addressing: file path plus a key path inside the document, default nested `<project>:` `<profile>:` `<KEY>:` (`docs/guides/secretspec.md:36`).
- Last-agreement record: a sibling key in the same document; whether it could be left unencrypted was not established.
- Authentication: age or PGP keys work without a network; KMS-backed files need the cloud service.
- Offline stand-in: the real tool, `sops` 3.13.3, with `age` 1.3.2 keys.
- Licence: MPL-2.0; not unfree.
- safix today: safix's own files are sops documents, which secretspec's provider can read (`docs/guides/secretspec.md:15-49`), and safix's sops driver is `crates/safix-core/src/sops/mod.rs`; for a third-party sops file, reachable only by composition through secretspec with `safix://`.
- Class: A.

### age

- Scheme: `age` (`age.rs:168-171`, `catalog.rs:49-51`).
- Reached through: the `age` crate in process (`age.rs:33-34`); the file is an encrypted dotenv blob (`age.rs:1-9`).
- secretspec value path: in process; a write decrypts the whole blob, changes one key, re-encrypts and writes the file (`age.rs:271-288`).
- Tool's own write channel: the `age` CLI reads its input from standard input by default (https://github.com/FiloSottile/age/blob/main/README.md, `main` branch).
- Addressing: file path plus a dotenv key.
- Last-agreement record: a companion key in the same blob.
- Authentication: an identity file or SSH key; no network.
- Offline stand-in: the real tool, `age` 1.3.2.
- Licence: BSD-3-Clause; not unfree.
- safix today: safix can store an entry in the `age` ciphertext format (`docs/reference/declaration-file.md:74`); whether that file and this dotenv blob share a layout was not checked (`secretspec.md:135`); for a secretspec age blob, reachable only by composition through secretspec with `safix://`.
- Class: A.

### ejson

- Scheme: `ejson` (`ejson.rs:524-527`, `catalog.rs:129-131`).
- Reached through: the `ejson` CLI: `decrypt --key-from-stdin <file>` (`ejson.rs:718-778`).
- secretspec value path: read only; the private key goes to standard input and the decrypted JSON comes back on standard output (`ejson.rs:1-18`, `718-778`); a write is refused (`ejson.rs:951-959`).
- Tool's own write channel: none that keeps the value off disk; the documented way to add a secret is to write it as plaintext into the JSON file and run `ejson encrypt <file>`, which encrypts new plaintext keys in place (https://github.com/Shopify/ejson/blob/master/README.md, `master` branch, which describes a newer key format than the packaged 1.6.0).
- Addressing: file path plus an RFC 6901 JSON Pointer.
- Last-agreement record: keys whose names start with `_` are left unencrypted by `ejson encrypt` (same README), so a `_`-prefixed sibling could hold it.
- Authentication: the private key; no network.
- Offline stand-in: the real tool, `ejson` 1.6.0.
- Licence: MIT; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, write direction; reading is safe.

## Password managers

### onepassword

- Schemes: `onepassword`, `onepassword+token`, `op` (`onepassword.rs:455-460`); `onepassword+token` and `OP_SERVICE_ACCOUNT_TOKEN` select a service account (`onepassword.rs:453`, `536-545`).
- Reached through: the `op` CLI: `item get --vault <v> --format json`, `read --no-newline <ref>`, `item list`, `item create --vault <v> -`, `item edit <id> --vault <v> <assignment>` (`onepassword.rs:713-718`, `786`, `1083`, `1478-1504`, `968-981`).
- secretspec value path: create sends a JSON template on standard input (`onepassword.rs:1502-1504`); update puts `value[concealed]=<value>` in the argument vector (`onepassword.rs:1483-1496`, asserted in the test at `2125-2140`); the service-account token travels in the child's environment (`onepassword.rs:536-545`); read from standard output.
- Tool's own write channel: a JSON template on standard input for `item create -`, and a template for `item edit`; the page warns that assignment arguments are logged in shell history and visible to other processes (https://developer.1password.com/docs/cli/reference/management-commands/item/, page undated, fetched 2026-12-24).
- Addressing: vault, item title, field.
- Last-agreement record: a concealed field on the item (`docs/guides/syncing-password-managers.md:255`).
- Authentication: a signed-in account session or a service-account token; both need the network.
- Offline stand-in: none in the locked nixpkgs.
- Licence: `_1password-cli` 2.41.1, marked unfree.
- safix today: a sync target, `crates/safix-core/src/onepassword.rs`, which sends every value and field as JSON on standard input and never spells an assignment (`onepassword.rs:1-11`).
- Class: B.

### bw

- Scheme: `bw` (`bw.rs:1202-1205`, `catalog.rs:90-92`).
- Reached through: the `bw` CLI: `status`, `list items`, `get item <id>`, `--nointeraction create item`, `--nointeraction edit item <id>` (`bw.rs:1465`, `1409`, `2265`, `2677-2708`, `2335-2366`).
- secretspec value path: create and edit send the encoded item JSON on standard input (`bw.rs:2335-2366`, `2677-2708`); the session key travels as `BW_SESSION` in the child's environment (`bw.rs:1228-1233`); read from standard output.
- Tool's own write channel: `bw create item` and `bw edit item` take an encoded JSON item piped from `bw encode` (https://bitwarden.com/help/cli/, page undated, fetched 2026-12-24); the session key is documented only as the `BW_SESSION` environment variable (same page).
- Addressing: folder and item name, by item identifier.
- Last-agreement record: a hidden custom field on the item (`docs/guides/syncing-password-managers.md:216`).
- Authentication: `bw login` registers a device against an account and needs the network (`modules/flake/checks/cli.nix:1300-1310`).
- Offline stand-in: `vaultwarden` 1.37.4 on a private network, for example a NixOS VM test; safix has recorded this as deferred and tests through a stub client (`crates/safix/tests/bitwarden.rs:1-16`).
- Licence: `bitwarden-cli` 2026.10.1 GPL-3.0-only, `vaultwarden` AGPL-3.0-only; neither unfree.
- safix today: a sync target, `crates/safix-core/src/bitwarden.rs`.
- Class: A.

### bws (Bitwarden Secrets Manager)

This is a separate product from the `bw` password-manager client above, with a separate CLI.

- Scheme: `bws` (`bws.rs:130-133`, `catalog.rs:99-101`).
- Reached through: the `bws` CLI: `secret list <project> --output json`, `secret create -- <key> <value> <project>`, `secret edit <id> --value=<value>` (`bws.rs:185-206`, `254`, `289-320`).
- secretspec value path: write puts the value in the argument vector on both create and edit (`bws.rs:289-320`); the access token comes from a credential or `BWS_ACCESS_TOKEN` (`bws.rs:7-11`); read from standard output of `secret list`.
- Tool's own write channel: `bws secret create <KEY> <VALUE> <PROJECT_ID>` and `bws secret edit <SECRET_ID> --value <VALUE>`; the page documents no standard-input or file form, so the only documented way to write a value is an argument vector (https://bitwarden.com/help/secrets-manager-cli/, page undated, fetched 2026-12-24).
- Addressing: project UUID plus a flat key name (`bws.rs:21-26`).
- Last-agreement record: each secret has a `--note` (same page).
- Authentication: a machine-account access token; every command calls the service, so a network is needed.
- Offline stand-in: none established; whether vaultwarden serves the Secrets Manager API was not established.
- Licence: `bws` 2.1.0, marked unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, write direction, through the documented CLI; whether Bitwarden's SDK offers a safe route was not examined.

### lastpass

- Scheme: `lastpass` (`lastpass.rs:104-109`).
- Reached through: the `lpass` CLI: `show --sync=now --password <name>`, `edit --sync=now <name> --password --non-interactive`, `add --sync=now <name> --password --non-interactive` (`lastpass.rs:145`, `311`, `372-426`).
- secretspec value path: write on standard input with `LPASS_DISABLE_PINENTRY=1` (`lastpass.rs:380-393`, `413-426`); read from standard output.
- Tool's own write channel: with `--non-interactive`, `edit` accepts data on standard input until EOF or, except for notes, the first newline (https://github.com/lastpass/lastpass-cli/blob/master/lpass.1.txt, `master` branch).
- Addressing: item name, default `secretspec/{project}/{profile}/{key}` (`lastpass.rs:184-200`).
- Last-agreement record: `--notes` and `--field=FIELD` exist on `add` and `edit` (same man page).
- Authentication: `lpass login`, which needs the network.
- Offline stand-in: none in the locked nixpkgs.
- Licence: `lastpass-cli` 1.6.2, GPL-2.0-or-later; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### dashlane

- Scheme: `dashlane` (`dashlane.rs:182-187`).
- Reached through: the `dcli` CLI: `<password|note|secret> -o json`, run with `HOME` and `APPDATA` pointed at a private directory (`dashlane.rs:367-397`, `438`).
- secretspec value path: read from standard output; every write is refused because `dcli` has no create, add, set, update or delete subcommand (`dashlane.rs:1-6`, `686-699`).
- Tool's own write channel: none; the vault guide lists only reads (`dcli p`, notes, secrets) (https://cli.dashlane.com/personal/vault, page undated, fetched 2026-12-24).
- Addressing: item title or URL plus a field (`dashlane.rs:77-110`).
- Last-agreement record: not applicable, since nothing can be written.
- Authentication: a `dcli` login, which needs the network; the vault is then synced locally (`docs/src/content/docs/reference/providers.mdx:880`).
- Offline stand-in: none; `dashlane-cli` and `dcli` are not packaged in the locked nixpkgs.
- Licence: not established.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, write direction; a read-only target is possible.

### keeper

- Scheme: `keeper` (`keeper.rs:130-133`, `catalog.rs:164-166`).
- Reached through: Keeper's Rust SDK `keeper_secrets_manager_core` in process (`keeper.rs:13-17`, `86-102`).
- secretspec value path: in process, then over HTTPS to Keeper; the value is set on a record field (`keeper.rs:414`, `504`).
- Tool's own write channel: the SDK's in-process API; no CLI is involved.
- Addressing: shared folder from the URI, record title `secretspec/{project}/{profile}/{key}`, field `password` (`keeper.rs:1-7`, `441`).
- Last-agreement record: records have custom fields (`keeper.rs:322`, `414`).
- Authentication: a Keeper Secrets Manager application bound with a one-time token; needs the network.
- Offline stand-in: none; no Keeper CLI or server is packaged in the locked nixpkgs (`keeper-commander` does not evaluate).
- Licence: not established.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### protonpass

- Scheme: `protonpass` (`protonpass.rs:194-199`).
- Reached through: the `pass-cli` CLI: `item view --vault-name <v> --item-title <t> --output json`, `item view ... --field <f>`, `item list <v> --output json`, `item delete --share-id <s> --item-id <i>`, `item create note --vault-name <v> --from-template -` (`protonpass.rs:301`, `320-334`, `455-466`, `506-562`).
- secretspec value path: a write lists the vault, deletes any existing item with that title, and creates a note item from a JSON template on standard input (`protonpass.rs:506-562`); writing to a named field is refused because `item update` takes the value only as `--field name=value` (`protonpass.rs:490-503`); read from standard output.
- Tool's own write channel: `item create ... --from-template -` reads a JSON template, including hidden `extra_fields`, from standard input; `item update` takes `--field` assignments in the argument vector (https://protonpass.github.io/pass-cli/commands/item/, page undated, fetched 2026-12-24).
- Addressing: vault name and item title, optionally a field.
- Last-agreement record: a hidden extra field can be set at creation through the template; changing it later is possible only through `item update`'s argument vector or by deleting and recreating the item, which is what secretspec does for the value.
- Authentication: a Proton login, which needs the network.
- Offline stand-in: none.
- Licence: `proton-pass-cli` 2.5.1, GPL-3.0-or-later; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B, with the caveat that every update replaces the item.

### passbolt

- Scheme: `passbolt` (`passbolt.rs:216-221`).
- Reached through: `go-passbolt-cli`: `list resource --json`, `get resource --id <id> --json`, `create resource --name <n> --<field> <value>`, `update resource --id <id> --<field> <value>` (`passbolt.rs:285-296`, `348`, `405`, `590-606`).
- secretspec value path: write puts the value in the argument vector (`passbolt.rs:590-606`); the user's private key and passphrase go into the child's environment as `USERPRIVATEKEY` and `USERPASSWORD` (`passbolt.rs:60-75`); read from standard output.
- Tool's own write channel: the README shows only `create resource --name ... --password "..."`, an argument vector, and no standard-input form (https://github.com/passbolt/go-passbolt-cli/blob/main/README.md, `main` branch); the CLI's other flags were not read.
- Addressing: resource name, optionally inside a folder; fields `password`, `username`, `uri`, `description` (`passbolt.rs:21-22`).
- Last-agreement record: the `description` field.
- Authentication: an OpenPGP private key and passphrase, plus a reachable Passbolt server.
- Offline stand-in: none; no Passbolt server is packaged in the locked nixpkgs (`passbolt` and `passbolt-server` do not evaluate).
- Licence: `go-passbolt-cli` 0.5.2, MIT; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, write direction, through the documented CLI; Passbolt's HTTP API was not examined.

## Secret servers and services

### vault

- Scheme: `vault` (`vault.rs:101`, `catalog.rs:238-240`).
- Reached through: Vault's HTTP API, shared with `openbao` in `vault_common.rs`: KV v2 `GET`/`POST` `/v1/<mount>/data/<path>`, `/v1/<mount>/metadata/<path>`, logins at `/v1/auth/approle/login` and `/v1/auth/jwt/login` (`vault_common.rs:1267-1299`, `1838`, `1935`).
- secretspec value path: HTTPS request body `{"data":{"value":...}}` for KV v2 (`vault_common.rs:1475`), response body on read (`vault_common.rs:39-41`).
- Tool's own write channel: `vault kv put` reads a value from standard input with `key=-`, or from a file with `@file` (https://developer.hashicorp.com/vault/docs/commands/kv/put, page undated, fetched 2026-12-24); the HTTP API body is the channel secretspec uses.
- Addressing: mount plus path, field `value`.
- Last-agreement record: KV v2 `custom_metadata` key-value pairs (`vault kv metadata put -custom-metadata`, https://developer.hashicorp.com/vault/docs/commands/kv/metadata).
- Authentication: a token, AppRole or JWT; a local dev server prints a root token and needs no outside network.
- Offline stand-in: `vault server -dev` from `vault` 2.0.3 or `vault-bin` 2.2.1, both unfree, or `bao server -dev` from `openbao` 2.7.2.
- Licence: `vault` BUSL-1.1, marked unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### openbao

- Scheme: `openbao` (`openbao.rs:110-113`, `catalog.rs:192-194`).
- Reached through: the same HTTP API code as `vault` (`vault_common.rs`).
- secretspec value path: as for `vault`.
- Tool's own write channel: `bao kv put` reads from standard input with `key=-` or a file with `@file` (https://openbao.org/docs/commands/kv/put/, page undated, fetched 2026-12-24).
- Addressing and last-agreement record: as for `vault`.
- Authentication: as for `vault`.
- Offline stand-in: `bao server -dev` from `openbao` 2.7.2.
- Licence: MPL-2.0; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### setec

- Scheme: `setec` (`setec.rs:181-184`, `catalog.rs:211-213`).
- Reached through: Setec's HTTP API: `/api/get`, `/api/info`, `/api/list`, `/api/put`, `/api/activate`, `/api/delete` (`setec.rs:286`, `351`, `362`, `394`).
- secretspec value path: HTTP request body on `put`, response body on `get` (`setec.rs:351`, `501`).
- Tool's own write channel: the `setec put` CLI prompts for the value; the HTTP equivalent is `POST /api/put` (https://github.com/tailscale/setec, README on `main`, fetched 2026-12-24).
- Addressing: path, default `[prefix/]secretspec/{project}/{profile}/{key}` (`setec.rs:1-12`).
- Last-agreement record: none documented; a secret is a named list of versioned byte strings (same README), so a companion entry.
- Authentication: the caller's Tailscale identity (`setec.rs:1-5`); `tls=false` exists for local development (`setec.rs:9-11`).
- Offline stand-in: the `setectest` Go package, an in-memory server with stub encryption (same README); it is Go-only, and `setec` is not packaged in the locked nixpkgs.
- Licence: BSD-3-Clause (same repository page); not packaged.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### infisical

- Scheme: `infisical` (`infisical.rs:311-314`, `catalog.rs:146-148`).
- Reached through: Infisical's REST API: `/api/v1/auth/universal-auth/login`, `/api/v4/secrets`, `/api/v2/folders` (`infisical.rs:520`, `760`, `942`).
- secretspec value path: HTTPS JSON body on write, response body on read (`infisical.rs:682`, `834-839`).
- Tool's own write channel: the API's create body carries `secretValue` (https://infisical.com/docs/api-reference/endpoints/secrets/create, fetched 2026-12-24); the `infisical` CLI says to pass `--file` or `NAME=@path` to keep values out of shell history (https://infisical.com/docs/cli/commands/secrets.md, fetched 2026-12-24).
- Addressing: project UUID, environment slug, folder path (default `/secretspec`), key (`infisical.rs:18-35`).
- Last-agreement record: `secretComment`, `secretMetadata` and `tagIds` (API create page above).
- Authentication: a machine identity exchanged for a token, or a token minted elsewhere; needs the server (`infisical.rs:7-16`).
- Offline stand-in: none; no Infisical server is packaged in the locked nixpkgs.
- Licence: `infisical` CLI 0.44.2, MIT; the server's licence was not established.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### doppler

- Scheme: `doppler` (`doppler.rs:1007-1010`, `catalog.rs:119-121`).
- Reached through: Doppler's REST API at `https://api.doppler.com/v3`: `/configs/config/secret`, `/configs/config/secrets`, `/configs/config/secrets/names` (`doppler.rs:102`, `925-975`).
- secretspec value path: HTTPS JSON body on `POST`, response body on `GET` (`doppler.rs:931`, `971`).
- Tool's own write channel: `doppler secrets set KEY` reads the value from standard input, which its help calls the recommended method (`pkg/cmd/secrets.go` on the `master` branch of https://github.com/DopplerHQ/cli).
- Addressing: project, config (default the secretspec profile), key (`doppler.rs:26-40`).
- Last-agreement record: not established; the pages fetched did not document a per-secret note.
- Authentication: a service-account, service, personal or CLI token; needs the network (`doppler.rs:6-24`).
- Offline stand-in: none.
- Licence: `doppler` CLI 3.77.1, Apache-2.0; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### fly

- Scheme: `fly` (`fly.rs:114-119`).
- Reached through: the `flyctl` CLI: `secrets list --app <a> --json`, `secrets set <NAME>=- --app <a>`, `secrets unset <NAME> --app <a>` (`fly.rs:148-166`, `208-213`, `305-328`, `351-356`).
- secretspec value path: write on standard input through `NAME=-` (`fly.rs:305-328`); a read is refused because Fly can encrypt but not decrypt (`fly.rs:1-6`).
- Tool's own write channel: `NAME=-` reads the value from piped standard input, up to 64 KiB (https://fly.io/docs/flyctl/secrets-set/, page undated, fetched 2026-12-24).
- Addressing: app name plus secret name.
- Last-agreement record: none; `secrets list --json` returns a `digest` per secret (fixture at `fly.rs:558`), whose algorithm was not established.
- Authentication: a Fly token; needs the network.
- Offline stand-in: none.
- Licence: `flyctl` 0.4.123, Apache-2.0; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, read direction.

### cloudflare

- Scheme: `cloudflare` (`cloudflare.rs:242-245`, `catalog.rs:108-114`, registered with `reads: false`).
- Reached through: Cloudflare's REST API at `https://api.cloudflare.com/client/v4`, `/accounts/<id>/secrets_store/stores/<store>/secrets`, with a token from a credential, `CLOUDFLARE_API_TOKEN`, or `wrangler auth token --json` (`cloudflare.rs:1-7`, `27`, `386`).
- secretspec value path: HTTPS JSON body on write (`cloudflare.rs:639`); a read is impossible because the API never returns stored plaintext (`cloudflare.rs:1-5`).
- Tool's own write channel: the API's create body carries `value`, which no response ever returns (https://developers.cloudflare.com/api/resources/secrets_store/subresources/stores/subresources/secrets/methods/create/, fetched 2026-12-24); `wrangler secrets-store secret create` prompts for the value and calls its `--value` flag insecure and only for testing (https://developers.cloudflare.com/workers/wrangler/commands/secrets-store/, fetched 2026-12-24).
- Addressing: account, store, secret name.
- Last-agreement record: each secret has a free-form `comment` (API page above), but without a readable value there is nothing to compare it with.
- Authentication: an API token or Wrangler OAuth; needs the network.
- Offline stand-in: none for the API secretspec calls; Wrangler's local mode keeps local secrets unencrypted in the project's data directory (Wrangler page above), which is a different store.
- Licence: `wrangler` 4.156.0, MIT and Apache-2.0; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: C, read direction.

### scaleway

- Scheme: `scaleway` (`scaleway.rs:139-142`, `catalog.rs:202-204`).
- Reached through: Scaleway's REST API at `https://api.scaleway.com/secret-manager/v1beta1/regions/<region>`: `/secrets`, `/secrets/<id>/versions` (`scaleway.rs:236`, `344`, `369`).
- secretspec value path: HTTPS JSON body on write (`scaleway.rs:577`), response body on read.
- Tool's own write channel: `scw secret version create <id> data=<value>` takes the value as an argument (https://github.com/scaleway/scaleway-cli/blob/master/docs/commands/secret.md, `master` branch); the HTTP API body is the channel secretspec uses.
- Addressing: region, project, secret path and name, default under `/secretspec/{project}/{profile}`.
- Last-agreement record: secrets have `tags` and a `description` (same CLI page).
- Authentication: a Scaleway API key; needs the network.
- Offline stand-in: none.
- Licence: `scaleway-cli` 2.62.0, MIT; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### kubernetes

- Schemes: `k8s+configmap`, `k8s+secret` (`kubernetes.rs:110-113`, `catalog.rs:183-185`).
- Reached through: the Kubernetes API through the `kube` and `k8s-openapi` crates: get, patch and create on ConfigMaps or Secrets (`kubernetes.rs:13-22`, `135`, `209-266`, `349`, `398`).
- secretspec value path: HTTPS request body to the API server on write, response body on read (`kubernetes.rs:245-266`).
- Tool's own write channel: `kubectl create secret generic --from-file=[key=]source` reads values from files (https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_secret_generic/, fetched 2026-12-24); the API body is the channel secretspec uses.
- Addressing: namespace, object name, data key.
- Last-agreement record: object annotations.
- Authentication: a kubeconfig; a local cluster needs no outside network.
- Offline stand-in: `k3s` 1.36.5+k3s1, `kind` 0.33.0, `minikube` 1.38.1.
- Licence: `kubectl` 1.37.2 and `k3s` Apache-2.0; not unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Note: a ConfigMap is stored unencrypted (`docs/src/content/docs/reference/providers.mdx:899`).
- Class: A.

## Cloud secret stores

### awssm (AWS Secrets Manager)

- Scheme: `awssm` (`awssm.rs:191-194`, `catalog.rs:82-84`).
- Reached through: the `aws-sdk-secretsmanager` crate: `GetSecretValue`, `CreateSecret`, `PutSecretValue` (`awssm.rs:57`, `337`, `470`, `491`).
- secretspec value path: HTTPS request body, in process.
- Tool's own write channel: `aws secretsmanager put-secret-value --secret-string file://...` or `fileb://` reads from a file (https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/put-secret-value.html, AWS CLI 2.44.8 reference).
- Addressing: region plus name `[prefix/]secretspec/{project}/{profile}/{key}` (`awssm.rs:24-28`).
- Last-agreement record: tags and description; secretspec applies tags only on create (`awssm.rs:31-38`).
- Authentication: the AWS credential chain; needs the service or a local emulator.
- Offline stand-in: `python3Packages.moto` 5.2.3 and `localstack` 4.13.0; whether the packaged moto includes its server extras, and whether the packaged localstack serves without its container image, was not established.
- Licence: `awscli2` 2.36.31, moto and localstack Apache-2.0; none unfree.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### awsps (AWS Systems Manager Parameter Store)

- Scheme: `awsps` (`awsps.rs:182-185`, `catalog.rs:68-70`).
- Reached through: the `aws-sdk-ssm` crate: `GetParameter`, `PutParameter` with `SecureString` (`awsps.rs:30`, `428`, `529`).
- secretspec value path: HTTPS request body, in process.
- Tool's own write channel: `aws ssm put-parameter` accepts `file://` (https://docs.aws.amazon.com/cli/latest/reference/ssm/put-parameter.html, AWS CLI 2.44.8 reference).
- Addressing: region plus path `[/prefix]/secretspec/{project}/{profile}/{key}` or a template (`awsps.rs:19-22`).
- Last-agreement record: parameter tags and description.
- Authentication: as for `awssm`.
- Offline stand-in: as for `awssm`.
- Licence: as for `awssm`.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: A.

### gcsm (Google Cloud Secret Manager)

- Scheme: `gcsm` (`gcsm.rs:268-271`, `catalog.rs:138-140`).
- Reached through: the `google-cloud-secretmanager` crate: `AccessSecretVersion`, `CreateSecret`, `AddSecretVersion` (`gcsm.rs:47`, `205`, `228`, `249`).
- secretspec value path: request body to the API, in process.
- Tool's own write channel: `gcloud secrets versions add <secret> --data-file=-` reads from standard input (https://cloud.google.com/sdk/gcloud/reference/secrets/versions/add, fetched 2026-12-24).
- Addressing: project plus id `secretspec2--{project}--{profile}--{key}` (`gcsm.rs:17-27`).
- Last-agreement record: labels, annotations and tags (`gcloud secrets create --labels --set-annotations --tags`, https://cloud.google.com/sdk/gcloud/reference/secrets/create).
- Authentication: Application Default Credentials; needs the service.
- Offline stand-in: a third-party emulator exists (https://github.com/blackwell-systems/gcp-secret-manager-emulator, Apache-2.0) but is not packaged in the locked nixpkgs; whether `google-cloud-sdk` 591.0.0 includes a Secret Manager emulator was not established.
- Licence: `google-cloud-sdk` evaluates with licence `free`; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### akv (Azure Key Vault)

- Scheme: `akv` (`akv.rs:406-409`, `catalog.rs:59-61`).
- Reached through: the `azure_security_keyvault_secrets` and `azure_identity` crates: `get_secret`, `set_secret` (`akv.rs:71-77`, `623`, `659`).
- secretspec value path: HTTPS request body, in process.
- Tool's own write channel: `az keyvault secret set --file <path>` reads from a file (https://learn.microsoft.com/en-us/cli/azure/keyvault/secret?view=azure-cli-latest, fetched 2026-12-24).
- Addressing: vault name plus secret name (`akv.rs:28-40`).
- Last-agreement record: tags and content type (`--tags`, `--content-type` on the same page).
- Authentication: a service principal, the Azure CLI session, or a managed or workload identity (`akv.rs:5-24`); needs the service.
- Offline stand-in: `lowkey-vault`, a test double for the Key Vault REST API (https://github.com/nagyesta/lowkey-vault), is not packaged; `azurite` 3.37.0 emulates Blob, Queue and Table storage only (https://github.com/Azure/Azurite).
- Licence: `azure-cli` 2.91.0, MIT; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

### aac (Azure App Configuration)

- Scheme: `aac` (`aac.rs:468-471`, `catalog.rs:33-44`).
- Reached through: App Configuration's REST API `/kv` with `GET`, `PUT`, `DELETE`, and Key Vault references resolved through the `akv` code (`aac.rs:1-6`, `681-683`, `1224`).
- secretspec value path: HTTPS request body.
- Tool's own write channel: `az appconfig kv set --value <value>` takes the value as an argument, and the page shows no file or standard-input form for `set` (https://learn.microsoft.com/en-us/cli/azure/appconfig/kv?view=azure-cli-latest, fetched 2026-12-24); the REST body is the channel secretspec uses.
- Addressing: store, key, label, optional prefix and tag filters (`aac.rs:22-36`).
- Last-agreement record: tags and content type (`--tags`, `--content-type` on the same page).
- Authentication: Entra identities or a connection string (`aac.rs:8-20`); needs the service.
- Offline stand-in: Microsoft publishes an App Configuration emulator (https://learn.microsoft.com/en-us/azure/azure-app-configuration/emulator-overview), not packaged in the locked nixpkgs.
- Licence: `azure-cli` 2.91.0, MIT; the service is proprietary.
- safix today: reachable only by composition through secretspec with `safix://`.
- Class: B.

## Not value stores in safix's sense

### env

- Scheme: `env`, read only (`env.rs:85-90`, `165`, `196`).
- What it does: reads the process environment.
- What covers it in safix: `safix run` sets a child's environment (`docs/reference/cli/reading-values.md:116-131`), and `safix env` prints it in shell, dotenv, JSON or GitHub Actions form (`docs/reference/cli/reading-values.md:178-208`).
- Class: D.

### dotenv

- Scheme: `dotenv` (`dotenv.rs:165-170`).
- What it does: reads and writes plaintext `.env` files.
- What covers it in safix: `safix import`, `safix init --from` and `safix env --format dotenv` (`docs/reference/cli/writing-values.md:8-27`, `116-143`; `docs/reference/cli/reading-values.md:208`).
- Class: D.

### file

- Scheme: `file` (`file.rs:82-89`).
- What it does: one plaintext file per secret (`file.rs:86`).
- What covers it in safix: `as_path` delivers a value as a file under `safix run` (`docs/reference/cli/reading-values.md:131`).
- Class: D.

### null

- Scheme: `null` (`null.rs:50-55`).
- What it does: stores nothing; defaults, generation and prompts only (`null.rs:54`, `85-92`).
- What covers it in safix: nothing is needed, because safix is the store; generation is `safix generate` (`docs/guides/secretspec.md:122`).
- Class: D.

### systemd-credential

- Scheme: `systemd-credential`, read only (`systemd_credential.rs:65-70`, `141`, `172`).
- What it does: reads credentials systemd passes to a unit.
- What covers it in safix: safix installs files at activation, which a unit can pass on with `LoadCredential` (`docs/guides/templates-and-services.md:15-24`).
- Class: D.

## Counts

| Class | Count | Providers |
| --- | --- | --- |
| A | 12 | keyring, kdbx, pass, gopass, sops, age, bw, vault, openbao, kubernetes, awssm, awsps |
| B | 11 | onepassword, lastpass, keeper, protonpass, setec, infisical, doppler, scaleway, gcsm, akv, aac |
| C | 6 | ejson (write), bws (write), dashlane (write), passbolt (write), fly (read), cloudflare (read) |
| D | 5 | env, dotenv, file, null, systemd-credential |
| E | 0 | none |

The total is 34, the number of registrations in the source.
Four of the twelve A stores and one B store already have a safix sync target: kdbx, pass, bw and onepassword, through `crates/safix-core/src/store.rs`, `pass.rs`, `bitwarden.rs` and `onepassword.rs`.

## Proposed build order

This ordering is a judgement about how many users each store plausibly has, not a measurement; no usage data was gathered.
Stores safix already syncs are left out.

Within A:

1. awssm.
2. vault and openbao together, since they share one API in secretspec (`vault_common.rs`) and openbao is the free offline stand-in for both.
3. kubernetes (`k8s+secret` first; `k8s+configmap` stores plaintext).
4. keyring.
5. awsps.
6. sops, for third-party sops files.
7. gopass.
8. age, for secretspec's dotenv-blob layout.

Within B:

1. gcsm.
2. akv.
3. doppler.
4. infisical.
5. lastpass.
6. protonpass.
7. keeper.
8. aac.
9. scaleway.
10. setec.

## Where full support would weaken a rule

- **bws**: the documented CLI takes a value only as an argument, on both create and edit, so a write would break safix's rule that a value never travels an argument vector; Bitwarden's SDK was not examined as an alternative.
- **passbolt**: the documented CLI takes a value only as an argument, and secretspec passes it that way, so a write would break the same rule; Passbolt's HTTP API, which needs client-side OpenPGP, was not examined.
- **ejson**: the only documented write puts the plaintext in the file on disk before `ejson encrypt` runs; the alternative, encrypting in safix's own code, would reimplement the format, against the precedent safix sets for sops, where the binary stays the cryptographic authority (`crates/safix-core/src/sops/mod.rs:1-7`); a read-only target needs no exception.
- **fly**: no value can be read back, so safix cannot read both sides before writing, compare, or judge a conflict; even a safix-to-fly mapping would write without knowing the far side, unless the `digest` that `secrets list` returns turns out to be comparable, which was not established.
- **cloudflare**: no value can be read back, for the same reason as fly, and nothing comparable is returned.
- **dashlane**: nothing can be written, so only a dashlane-to-safix mapping is possible; that does not break a rule, but the other modes cannot exist.
- **protonpass**: the value and a hidden field can cross on standard input only when an item is created, so every update deletes and recreates the item, as secretspec does; keeping the item's identity across an update would need `item update`'s argument vector.

## Not established

- The licences of `dcli`, Keeper's SDK, and the Passbolt and Infisical servers.
- Whether Doppler offers a per-secret note.
- Whether a sops sibling key can be left unencrypted.
- The algorithm behind flyctl's `digest`.
- Whether the packaged moto includes its server, and whether the packaged localstack runs without its container image.
- Whether `google-cloud-sdk` ships a Secret Manager emulator.
- Whether vaultwarden serves the Bitwarden Secrets Manager API.

## Corrections, 2026-12-24

Read in the tools' own source while building the password-manager targets; each correction names where it was read.

- **lastpass**, tool's own write channel: `lpass edit --non-interactive` reads standard input to the end of the stream for every field, not to the first newline, and drops exactly one trailing newline (`edit.c`, `read_file_buf` and the `value[len - 1]` strip in `edit_account`, `lastpass-cli` 1.6.2 as nixpkgs fetches it); it keeps the bytes before the first NUL, because the length is taken with `strlen`.
- **lastpass**, addressing: `lpass show` prints `Multiple matches found.` on standard output and exits zero when several accounts match a name (`cmd-show.c`, the `found != last_found` branch calls `exit(EXIT_SUCCESS)`), so a caller must detect ambiguity itself; a name matches an account's id, its name or its full name (`cmd.c`, `find_matching_accounts`).
- **lastpass**, last-agreement record: `lpass edit --field` is refused on a site account with "Editing fields of entries that are not secure notes is currently not supported." (`edit.c`), so `--field` cannot hold the record on the accounts a mapping names; safix keeps it in a companion account instead.
- **lastpass**, offline stand-in: the source tree carries one; `cmake --build . --target lpass-test` builds the client with `-DTEST_BUILD`, which links `test/http_mock.c`, a fixed vault for `user@example.com`, in place of the HTTP layer, and needs no network.
- **protonpass**, tool's own write channel: a template's `extra_fields` exist only from `pass-cli` 2.6.0; the 2.5.1 that nixpkgs packages accepts a template without them, so the hidden field cannot be set at creation with the packaged version.
- **bws**, tool's own write channel: confirmed as having no private channel; `bws` 2.1.0 takes a secret's value only as a positional argument or `--value`, so the write direction is not built.
- **passbolt**, tool's own write channel: confirmed as having no private channel; `go-passbolt-cli` 0.5.2 takes a resource's password only as `--password <value>`, so the write direction is not built.
- **keeper**, Commander's channel: Keeper Commander's batch mode reads its commands from the same standard input as its own login prompt, so a value line could be read as a password attempt; no write through Commander keeps a value private.
- **lastpass**, refreshing: `lpass sync` downloads nothing; it loads the key and waits for the upload queue to drain (`cmd-sync.c` calls `init_all` with no blob). A reading command with `--sync=now` is what fetches the vault, when the service holds a newer version than the local copy (`blob.c`, `blob_get_latest`).
- **lastpass**, last-agreement record: `lpass show --json` prints `last_modified_gmt`, and it cannot stand in for a record of the agreement: the client never sets it, and saving the local copy writes the word `skipped` in its place for every account (`blob.c`, `write_account_chunk`), as `crates/safix/tests/lastpass_mock.rs` observes on the real client.
- **bws**, offline stand-in: the tool's repository ships one, `crates/fake-server` at tag `bws-v2.1.0`, but it has no route for `bws secret list <project>` (`/api/projects/<id>/secrets`), answers with a fixed set of ciphertexts, and speaks plain HTTP, which the vendor's 2.1.0 build refuses with "URL scheme is not allowed".
- **bws**, error wording: 2.1.0 prints a server's refusal as `Received error message from server: [404 Not Found] <body>`, seen on the vendor's build against a local server.
- **passbolt**, offline stand-in: the packaged client logs in to and reads from any server that answers seven routes, which `crates/safix/tests/passbolt_client.rs` does.
- **keeper**, reading: Commander 18.2.1 reads one record with `get --format json --legacy -- <uid>` and closed standard input; it runs a file in the working directory named like its command as a script (`__main__.py`), prints `******` for a password the account may not view (`record.py`), and exits zero having printed nothing when a persistent login needs an answer (`cli.py`, `do_command`).
- **vault** and **openbao**: safix writes through the clients' `kv put` and `kv patch` with `<key>=-` on standard input, not the HTTP API, and every write carries KV version 2's `-cas` with the version the run read, so a write never lands on a change another writer made in between.
  The last-agreement record is a companion secret `<path>.safix-sync-state` beside the mapped one, not `custom_metadata`, which principals that cannot read values may be able to read.
  Observed against `bao` 2.7.2 and `bao server -dev`; Vault itself is unobserved.
- **awssm** and **awsps**: the channel safix uses is `file:///dev/stdin`.
  The CLI reads a `file://` parameter in Python's text mode (`awscli/paramfile.py` `get_file` through `awscli/compat.py` `compat_open`, awscli2 2.36.31), which turns a carriage return into a newline, so that channel is exact only for values without one; `aws_cli.rs` observed the conversion against moto 5.2.3.
  A create is conditional on the service; a change is not, since neither service offers check-and-set on a value, and Secrets Manager's `--client-request-token` is idempotency, not a comparison.
  The packaged moto includes its server: `moto_server` from moto 5.2.3 runs offline.
- **doppler**: per the 3.77.1 source, standard input is read line by line and rejoined, so a trailing newline and any carriage return are lost and a line over 64 KiB fails (source reading, not exercised).
- **akv**: `az keyvault secret set --file` reads the file in Python text mode (azure-cli 2.91.0 `keyvault/_validators.py`), so it converts carriage returns (source reading, not exercised).
- **scaleway**: `scw` has an exact `@file` channel, `data=@<path>`, which reads the named file's bytes (`core/arg_file_content.go`); the `data=<value>` form above is not the only one (source reading, not exercised).
- **gcp**: `gcloud secrets versions add --data-file=-` reads standard input as bytes (`command_lib/secrets/util.py` `ReadFileOrStdin` with `is_binary=True`, google-cloud-sdk 594.0.0) and refuses more than its default maximum size.

## Corrections, 2026-12-25

- **doppler**: a trailing newline is carried exactly after all.
  The 3.77.1 client joins the lines it reads without their terminators, so a value sent with one newline more than it holds arrives as itself; only a carriage return at the end of a line and a line over 65535 bytes cannot be carried.
  `doppler secrets upload /dev/stdin` reads standard input too, and sends the document for the service to parse by rules the client does not document, so safix does not use it.
  Both were run against a local stand-in for the API.
- **infisical**: the 0.44.2 client has an exact private channel, `secrets set --file` naming a link to `/dev/stdin` whose name ends in `.yaml`, which selects its YAML reader; without that ending it reads dotenv, one line a value.
  `NAME=@<file>` stores the literal text `@<file>` when a token is used, because `runSecretsSet` passes the unprocessed arguments on in that branch.
  Without a token the client starts a browser login by itself.
  All three were run against a local stand-in for the API.
  The server trims a value and keeps at most one final newline (`deprecated-secret-router.ts`, Infisical v0.167.31, source reading).
