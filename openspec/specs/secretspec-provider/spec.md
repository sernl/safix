# secretspec-provider Specification

## Purpose

How safix answers secretspec's external provider protocol, so a project that uses secretspec resolves values from safix custody read-only, with the reach `safix get` has for the same user and repository and no more.

## Requirements

### Requirement: The endpoint speaks provider protocol version 1 and refuses every other

The endpoint SHALL implement `secretspec.provider` version 1 over its standard input and output as bounded NDJSON carrying JSON-RPC 2.0.
An initialization naming another protocol, or whose versions omit 1, SHALL be answered `unsupported_version` and the endpoint SHALL exit.

#### Scenario: A host offering only a later version

- **WHEN** `rpc.initialize` arrives with `protocol` `secretspec.provider` and `versions` `[2]`
- **THEN** the response is an error of kind `unsupported_version`
- **AND** the endpoint exits after sending it

#### Scenario: A host offering version 1 among others

- **WHEN** `rpc.initialize` arrives with `versions` `[1, 2]` and a valid application member
- **THEN** the result names `protocol` `secretspec.provider` and `version` 1
- **AND** its `server` is `safix` with the command's version

### Requirement: Requests are parsed strictly

The endpoint SHALL refuse a request with an unknown envelope or `params` member, a duplicate key, a non-increasing id, a frame over the active limit, or an application method before initialization, as protocol version 1 requires.
A frame it cannot parse SHALL end the session rather than be skipped.

#### Scenario: An unknown member in params

- **WHEN** an initialized session receives `provider.get` whose `params` carries a member besides `address`
- **THEN** the response is an error of kind `invalid_params`
- **AND** nothing is decrypted

#### Scenario: An application request before initialization

- **WHEN** `provider.get` is the first request of a session
- **THEN** the response is an error of kind `invalid_request`
- **AND** the endpoint exits

### Requirement: The provider URI names one holder and nothing else

The endpoint SHALL accept `safix://<holder>`, where the holder is a name `safix get` accepts as its user, and `safix://`, which selects the default user as `safix get` does.
Any other URI form SHALL be refused at initialization with `invalid_params`.

#### Scenario: A URI with a query

- **WHEN** initialization carries `uri` `safix://alice?entry=other.nix`
- **THEN** the response is an error of kind `invalid_params`
- **AND** no declaration is evaluated

#### Scenario: A URI with an empty authority

- **WHEN** initialization carries `uri` `safix://` in a repository whose only holder is `alice`
- **THEN** every later operation resolves entries `alice` holds

### Requirement: The repository is the one holding the manifest, and only an allowed one is served

The endpoint SHALL operate on the repository containing the initialization's `context.base_dir`, and SHALL refuse a null `base_dir`.
It SHALL serve that repository only when its canonical root is listed in the user's provider-roots file, and SHALL refuse with `permission_denied` before evaluating any declaration otherwise.

#### Scenario: A repository not on the list

- **WHEN** a secretspec manifest naming `safix://alice` lives in a repository whose root the user has not allowed
- **THEN** the first operation is refused with kind `permission_denied`
- **AND** no declaration is evaluated and no document is read

#### Scenario: An unsafe provider-roots file

- **WHEN** the provider-roots file is group-writable, a symlink, or owned by another user
- **THEN** every operation is refused with kind `permission_denied`
- **AND** the refusal code recorded is `safix::provider_roots_unsafe`

#### Scenario: Allowing is exact, not by prefix

- **WHEN** `/home/alice/src` is listed and the manifest lives in the repository rooted at `/home/alice/src/app`
- **THEN** the operation is refused with kind `permission_denied`

### Requirement: Convention addresses resolve through the declared contract

A convention address SHALL resolve to the entry whose variable equals its key in the declared profile named by its profile.
A profile the declarations do not declare, or a project differing from a declared project name, SHALL be refused with `invalid_params`.
Two entries deriving one variable SHALL be refused with `conflict`.

#### Scenario: A key matching a declared variable

- **WHEN** `provider.get` names project `web-api`, profile `default` and key `DATABASE_URL`, and the declarations place entry `database_url` with variable `DATABASE_URL` for the holder
- **THEN** the result is `found` with that entry's value

#### Scenario: An undeclared profile

- **WHEN** `provider.get` names profile `production` and the declarations declare only `default`
- **THEN** the response is an error of kind `invalid_params`
- **AND** it is not a `missing` result

#### Scenario: A different project

- **WHEN** the declarations declare project name `web-api` and `provider.get` names project `billing`
- **THEN** the response is an error of kind `invalid_params`

### Requirement: Native addresses name an entry directly

A native address SHALL name a safix entry by `item` and resolve it in the session's profile, or `default` when the session names none.
The endpoint SHALL advertise no coordinate beyond `item`, and SHALL refuse any other coordinate with `invalid_params`.

#### Scenario: A reference to a hyphenated entry

- **WHEN** `provider.get` carries a native address with `item` `db-password` the holder holds
- **THEN** the result is `found` with that entry's value

#### Scenario: An unsupported coordinate

- **WHEN** a native address carries `field` `password`
- **THEN** the response is an error of kind `invalid_params`

#### Scenario: One resolution for every method

- **WHEN** `provider.resolve_address` is sent a convention address that resolves to entry `database_url`
- **THEN** the result's coordinates are `item` `database_url` with every other coordinate null
- **AND** `provider.get` with a native address naming that item returns the same value as with the convention address

### Requirement: Missing means not placed, and every failure is an error

The endpoint SHALL return `missing` only when the declarations place no value at the address or the placed value has not been stored.
A placed value that has not been stored and whose entry declares `fallback` SHALL be an error of kind `operation_failed` whose message is `safix::fallback_not_served`, from `provider.get`, `provider.get_many` and `provider.exists` alike, and no store SHALL be asked.
Every other failure SHALL be an error with a stable kind, never `missing`.

#### Scenario: An undeclared key

- **WHEN** `provider.get` names a key no entry's variable equals in the profile
- **THEN** the result is `missing`

#### Scenario: A declared entry with no ciphertext yet

- **WHEN** the holder holds the entry and its document does not exist
- **THEN** the result is `missing`

#### Scenario: An entry resting on a fallback

- **WHEN** the entry declares `fallback = ["openbao"]` and safix holds no value for it
- **THEN** the response is the error `safix::fallback_not_served`, and no store client is started

#### Scenario: An entry the holder does not hold

- **WHEN** the address resolves to an entry another holder holds and this one does not
- **THEN** the response is an error of kind `permission_denied`

#### Scenario: No identity decrypts

- **WHEN** the invoking user's identities include no recipient of the document
- **THEN** the response is an error of kind `permission_denied`

### Requirement: Errors carry no name, path, value or subprocess output

Every error message the endpoint sends SHALL be a safix refusal code or a fixed sentence naming the condition.
It SHALL NOT contain an entry name, a variable, a path, a value or any text a subprocess wrote, and the endpoint SHALL write nothing to its standard error.

#### Scenario: A failed decryption with a canary

- **WHEN** a decryption fails while the requested key and the document path both contain the string `CANARY`
- **THEN** neither the error response nor the endpoint's standard error contains `CANARY`

### Requirement: Values cross as exact text

A found value SHALL be the JSON string of the stored bytes when they are valid UTF-8, with `expires_at_unix_ms` null and no `revision`.
A value that is not valid UTF-8 SHALL be refused with `operation_failed`, and SHALL NOT be replaced, re-encoded or truncated.

#### Scenario: A multi-line value

- **WHEN** the stored value is `line one\nline two\n` with its trailing newline
- **THEN** the result's `value` decodes to exactly those bytes

#### Scenario: A binary value

- **WHEN** the stored value contains the byte `0xff`
- **THEN** the response is an error of kind `operation_failed`
- **AND** no `found` result is sent

### Requirement: Batch reads decrypt each document once and fail as a whole

`provider.get_many` SHALL resolve every address before decrypting, decrypt each distinct document at most once, and return one result per request in request order.
Any error SHALL fail the whole batch.

#### Scenario: Two entries in one document

- **WHEN** `provider.get_many` names two entries keyed in one audience document
- **THEN** the document is decrypted once
- **AND** both results are `found` in request order

#### Scenario: One failing entry

- **WHEN** one request in a batch names an entry the holder does not hold
- **THEN** the whole response is an error of kind `permission_denied`
- **AND** no value is sent

### Requirement: Presence is judged without decrypting

`provider.exists` SHALL answer from file presence for an entry in its own file and from the document's plaintext key names for an entry keyed in a shared document, and SHALL NOT decrypt.

#### Scenario: Presence of a keyed entry

- **WHEN** `provider.exists` names an entry keyed in a stored YAML audience document
- **THEN** the result is `exists` true
- **AND** no decryption subprocess runs

### Requirement: Reflection lists the holder's declarations without values

`provider.reflect` SHALL return one declaration per entry the holder holds in the requested profile, keyed by its variable, with its description, its required flag and a reference naming the entry.
It SHALL NOT include a default, a value or anything decrypted.

#### Scenario: An entry with a declared default

- **WHEN** the holder holds an entry whose declaration sets `default`
- **THEN** that entry's reflected declaration carries `description`, `required` and `ref` and no other member

### Requirement: Writes through the protocol are refused

The endpoint SHALL NOT advertise `provider.set`, `provider.set_expiring`, `provider.delete`, `provider.clear`, `provider.check_writable`, `provider.check_deletable` or `provider.describe_write_target`, and SHALL answer each with `capability_required` without reading or writing the repository.
Both produced-value persistence fields SHALL be `persist`.

#### Scenario: secretspec set against safix

- **WHEN** a user runs `secretspec set API_TOKEN` with a provider `safix://alice`
- **THEN** the command fails
- **AND** every file in the repository is byte-identical before and after

#### Scenario: A generated declaration

- **WHEN** a secretspec declaration with `generate = true` resolves against `safix://alice` and safix holds no value for it
- **THEN** no file in the repository changes

### Requirement: Every read is reasoned and recorded

Each value read SHALL obtain its reason from the session's `context.reason`, else `SAFIX_REASON`, apply the user's and repository's reason policy, and append one audit record per entry before decrypting it.
A refused reason SHALL be answered `permission_denied`, and an unwritable audit log under a refusing policy SHALL be answered `unavailable`.

#### Scenario: A reason supplied by the host

- **WHEN** secretspec initializes with `context.reason` `deploy` and reads one entry
- **THEN** one audit record with verb `provider`, the entry's name and reason `deploy` precedes the decryption

#### Scenario: Presence checks are not recorded

- **WHEN** a session answers only `provider.exists` and `provider.reflect`
- **THEN** no audit record is appended

### Requirement: The claim file passes only what the endpoint reads

The claim SHALL name an absolute executable and an `environment` list of exactly the identity locators, declaration selectors, `SAFIX_REASON` and agent-detection variables the endpoint reads.
It SHALL NOT name any tool-path override, so the packaged command's pinned tools apply in every session.

#### Scenario: A caller's tool override

- **WHEN** a user runs secretspec with `SAFIX_SOPS` set to another program and the claim `register` wrote
- **THEN** the endpoint runs the packaged sops

#### Scenario: A registered claim is a regular file

- **WHEN** `safix provider register` completes
- **THEN** the user claim directory holds `safix.secretspec.json` as a regular, non-symlink file not writable by group or others

### Requirement: The consumption modules can install the claim

The NixOS and home-manager consumption modules SHALL offer `safix.secretspecProvider.enable`, which installs the system claim or the user claim respectively as a regular file secretspec accepts.

#### Scenario: The NixOS system claim

- **WHEN** a host enables `safix.secretspecProvider.enable` in the NixOS module
- **THEN** `/etc/secretspec/providers.d/safix.secretspec.json` is a regular file owned by root with mode `0444`
- **AND** a user on that host whose repository is allowed resolves `safix://` values with the pinned secretspec

### Requirement: A batch's records are flushed per document and before any value leaves

The records of one document's entries SHALL be appended under one hold of the access log's lock and flushed once for each log generation they reach, before that document is decrypted.
No value of a batch SHALL be sent before every record of the batch is flushed.

#### Scenario: A batch flushes once per document

- **WHEN** `provider.get_many` names thirty entries the holder holds in three documents
- **AND** the log does not rotate during the batch
- **THEN** thirty audit records are appended, one per entry
- **AND** the endpoint flushes the log three times, each before the decryption of the document whose records it holds

#### Scenario: A document's records cross a rotation

- **WHEN** the records of one document reach the log's size cap part way through
- **THEN** the generation rotated away is flushed before it is renamed and the new one is flushed after the last record
- **AND** every record is in one of the two generations, in order, none lost or repeated

#### Scenario: Records that cannot be written release no value

- **WHEN** the log cannot be appended under a refusing policy and a batch is read
- **THEN** the response is an error of kind `unavailable`
- **AND** no value appears in the endpoint's output

### Requirement: No value is written after a request's deadline

The endpoint SHALL start no write of a frame holding a value at or after its request's deadline and SHALL NOT wait for the reader past it.
A result that reaches the writer too late to start SHALL be answered `deadline_exceeded`.
A frame the reader has not taken whole by the deadline SHALL be stopped there, wiped, and the session ended; bytes of it written before the deadline stay in the pipe with no terminating LF.

#### Scenario: A result that arrives late

- **WHEN** a `provider.get` result holding a value reaches the writer after the request's deadline
- **THEN** the response for that id is an error of kind `deadline_exceeded`
- **AND** the value appears nowhere in the endpoint's output

#### Scenario: A reader that stops reading

- **WHEN** a `provider.get` result holding a value larger than the output pipe is written and the requester reads none of it
- **THEN** the endpoint stops writing at the request's deadline and exits
- **AND** the bytes it wrote hold no LF, so no frame is decoded from them

#### Scenario: A slow reader within the deadline

- **WHEN** the requester reads the same result in small, slow reads that finish before the deadline
- **THEN** it receives the whole frame and the session continues

### Requirement: A reader that stops reading cannot hold the endpoint

The endpoint SHALL give each frame holding no value at most five seconds to be taken whole by its reader, and SHALL end the session when one is not.
No later frame SHALL be written on a stream a frame was stopped part way through.

#### Scenario: A refusal nobody reads

- **WHEN** the endpoint answers a request with an error and its reader takes none of the frame for five seconds
- **THEN** the endpoint stops writing and the session ends

### Requirement: The endpoint leaves its output in the mode it found it

The endpoint SHALL turn its output's non-blocking flag on only when it was off, and when it did, SHALL turn it off again when the session ends, whether by return, error, a frame not taken, or a signal the command catches.
A process killed by an uncaught signal MAY leave the flag on.

#### Scenario: A duplicate of the output after the session

- **WHEN** a session ends normally, by a write failure, or by a frame its reader did not take
- **THEN** every duplicate of the output descriptor sees the non-blocking flag as it was before the session

### Requirement: The endpoint refuses an entry nothing stores

A read of an entry declared `stored = false`, by convention or by reference, SHALL be answered with an error saying that `safix run` asks for it, and SHALL NOT be answered `not_found`.

#### Scenario: An unstored entry is read

- **WHEN** `provider.get` names `OTP`, declared `stored = false`
- **THEN** the response is an error naming `safix::entry_not_stored`, and nothing is decrypted
