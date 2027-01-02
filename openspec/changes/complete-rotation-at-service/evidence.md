# Service rotation evidence

## Real database servers

Each row passed a single login changing its own password, then two logins alternating with a separate administrator and explicit retirement.
The NixOS VM and host jobs run `modules/flake/checks/service-rotation.sh` as an unprivileged user.
The cloud guests use their distribution packages without Nix.

| Host | PostgreSQL | MariaDB | Actions run |
| --- | --- | --- | --- |
| NixOS VM | 18.6 | 11.4.13 | 53279616930 |
| Fedora 45 | 18.3 | 12.3.4 | 53278473096 |
| Alpine 3.25 | 19.0 | 11.8.10 | 53279334175 |
| Debian 13 | 17.12 | 11.8.10 | 53279334175 |
| Ubuntu 24.04 | 16.16 | 10.11.14 | 53279334175 |
| Ubuntu 26.04 | 18.7 | 11.8.6 | 53279334175 |
| macOS, Homebrew | 17.12 | 13.1.2 | 53276471634 |
| macOS, Nix | 18.6 | 11.4.13 | 53278578558 |

Debian had both PostgreSQL 15 and 17 installed.
Alpine refused the client outside the mounted directories in run 53278578285.
The correction in `8febaefe` binds only the packaged executable from Alpine's libexec tree.
Like the other native tools, it is checked by path, not held open across launch.
The file and each parent must belong to root and not be writable by group or others.

On Ubuntu 24.04 the first attempt refused before preparation.
Applying the profile extracted from the generator guide allowed the same checkout to rotate with the system restriction still enabled.
Ubuntu 26.04 worked without that profile change.
Its disposable MariaDB data directory was a separate tmpfs below `/var/lib/mysql`, without relaxing AppArmor.
A default Debian container refused first without a client and then without permission to create the sandbox.
Before the database-specific metadata grant, Homebrew OpenSSL 3.5.10 loaded but the two clients could not load their linked libraries in run 53274373881.
The Homebrew test checked that a file in the account's home, a file under the Homebrew configuration directory and the identity file stayed unreadable in the sandbox.

## Recovery and disclosure

Run 53279616930 passed all 21 service tests, including the two database suites, the full Git object store and interruptions at checkout, index and commit boundaries.
The database cases use the declarations in the rotation guide and exercise operator scripts as well as built-in clients against real servers.
They interrupt rotation and retirement after client calls and resume with the saved credential.

- `62148ff6` adds the random wrong-password challenge and server-side limits on lock and statement waits.
  `refuse_trust` checks missing input, a stored password and a pending retry against a real PostgreSQL server configured with `trust`.
  `locked_role` holds a database lock, observes the pending statement, requires a timeout, then unlocks and retries with the same candidate.
- `sql::postgres` and `sql::mariadb` check password canaries in client arguments, shell exports, diagnostics and the blocked statement.
  They check candidate bytes against PostgreSQL statement logging and MariaDB general, slow and binary logs.
  A verifier can still be logged.
  `refuse_plugin` checks a MariaDB authentication change during an interrupted rotation.
- The key-pair and separate-authority scripts check their arguments and environment, then deliberately print each input to standard error.
  The tests require the unrelated diagnostic to survive and the values to be absent.
  The pair test failed before implementation in 53257781763, the authority test in 53260886651 and first issuance in 53262515006.
- TLC explored 93 states without an error in run 53257447958.
  Splitting a promotion violated `Whole` and issuing before committing violated `Recoverable`.

No deploy-key API was contacted or tested.

## Delivery and retirement

Commit `e4ab3384` exercised PostgreSQL and MariaDB against NixOS (53287017561) and Debian (53287016980), and PostgreSQL against standalone macOS (53287017918).
The receiver ran its own service and reported successful or failed actions over SSH.
The test killed the operator after the database update, rotated the administrator again before retirement, rolled back the receiver, blocked a restart and installed a generation with only the new password.
Both logins kept working through those faults.
After fresh confirmation the test aged only the unsigned fixture receipt and ran `safix rotate --due --deploy --yes`.
The previous login then failed and the new one still worked.

The NixOS case checked the text and JSON for a named single-login rotation before rebuilding.
Deployment status named the stale entry, confirmed the values after activation and named a newly declared entry not yet rebuilt.
The full comparison stayed unknown and returned a nonzero status.
A due run did not change the commit, and PostgreSQL counted exactly one update of the role.
