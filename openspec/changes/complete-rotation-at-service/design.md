# Design

## Context

Service rotation survives interruptions, but covers one generated value and only scripts the project writes itself.
A key pair, a login with its user name, and a service that needs an administrator cannot be rotated.
Somebody must set the first value by hand.
The PostgreSQL and MariaDB tests are ignored by default and no workflow runs them.

The archived change `2027-01-01-rotate-at-service` holds the recovery protocol and its model.
This change extends that protocol and keeps its states, recovery rules and limits.

## Decisions

### A credential can have several parts

Treat all outputs of the generator as one credential that is prepared, verified, promoted, retained and retired together.
Allow every random type, `command`, `ssh_private_key`, `wireguard_private_key`, `rsa_private_key`, `age_identity` and `x509_identity`, with their public halves.
A multi-part record uses format version 2 and a single-part record stays version 1, so an older safix refuses what it cannot read and keeps reading what it can.
`"$old"` and `"$new"` stay the main output.
Each further output is `"$old_<name>"` and `"$new_<name>"`, with the same read-once files.
A public half becomes visible outside the record only at promotion.

### Another secret can authorize the change

`uses` lists entries the rotating person can read, such as an administrator's login.
Scripts receive each as the read-once file `"$use_<name>"`, masked in diagnostics like the credential.
It is an authority and not an input to the value, so rotating it does not remint anything that lists it.
Refuse a listed entry that is missing, is the credential itself, or has a rotation in progress.
Sign and digest the list with the other service rules.
Say in the guide that machines should not be able to read such an entry.

### safix can create the first credential

With no stored value, commit the candidate first and then run `create`.
Here `verify` receives no old value and answers `none` or `new`; only a first rotation accepts `none`.
Without `create`, keep refusing and name `safix set`.

### Common services need no scripts

`service.type` names a built-in service with typed options, and excludes the script fields.
Start with `postgresql` and `mariadb`, each with one login or two alternating logins, and then `github-deploy-key`.
Built-ins run the service's own client in the same sandbox, as scripts do, so no client library and no cryptography enters safix.
The declaration holds only names and options.
Digest the type and options but not the shipped script, so that upgrading safix is not reported as drift.

For two logins the credential is a password and an output holding the user name in use.
Both logins must exist already and have the same rights; safix never creates or drops a database user.
The administrator, where one is used, may not be one of the two.
Require a verified server certificate for every host except `127.0.0.1` and `::1`, even for `localhost`.
Require a rejected random password for each account before preparing a candidate and when checking the result.
Limit statement and lock waits on the server, not just the connection attempt.
No value may reach an argument vector, an environment variable or the server's statement log.
Use anonymous pipe descriptors for a PostgreSQL service file and a MariaDB defaults file.
PostgreSQL's `\password` computes a verifier in the client.
In MariaDB 11.4.13, `SET PASSWORD = PASSWORD(...)` exposed a synthetic password in the process list and in general and slow logs.
`ALTER USER ... IDENTIFIED BY` also exposed it in the binary log.
Instead send a verifier computed by OpenSSL on standard input only for a single `mysql_native_password` authentication method.
Never select a new plugin in the update.
A single login can inspect itself with `SHOW CREATE USER CURRENT_USER()` and change its own password with no administrator.
For a pair inspect the account in `mysql.global_priv` as the separate administrator.
Server logs can contain a verifier; restrict access even when rotating long random passwords.

Use the same document and unit checks for deployment status and retirement.
Without a deployment fingerprint this confirms values only, not the machine configuration.
Retirement requires both the password and the login, even if they are stored in separate documents.
A named request after a completed rotation starts a new rotation, so direct the operator to deployment status unless retirement is still pending.

For a deploy key, install the new key beside the old one and remove the old one at retirement.
Compare the key itself, never only its title, and page through the full list.
Authorize with a GitHub App key, or with a token.
Deleting a personal token deletes the deploy keys it created, so recommend the App and warn about the token.
Keep this one marked experimental until it has run against GitHub.

## Limits

One checkout stays the only writer.
A service that accepts one credential still has a gap until deployment.
GitHub offers no endpoint that creates a personal access token, so those are only watched for expiry.

## Evidence required

- Extend `Rotation.tla` with a first credential and a multi-part promotion, each with a variant that must fail.
- Run both database suites in the automatic checks on real servers, for scripts and built-ins, with one and two logins, and kill the process at every boundary.
- Test that the values of all parts and of every used entry appear in no argument, environment, log or diagnostic.
- Test GitHub against a local stand-in with lost replies, pagination, a revoked token and a rate limit.
