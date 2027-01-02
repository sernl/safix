---
title: "Rotating secrets"
---

## What you will have

This page shows you how to declare how long a value may live, see which values have outlived that, and mint new ones — by hand or on a timer.
At the end a policy governs a class of entries, `safix list` and the picker count each one down, `safix check` reports the ones past their deadline, and a user timer on your workstation re-mints what a generator can mint.

A deadline is not custody.
Assigning one encrypts nothing and takes nothing back; see the revocation rule in [Custody](../concepts/custody.md).
What rotation adds is that an old value is reported as old, and that minting its replacement is one verb.

## Steps

1. Declare a policy.
   A policy is an interval, named once, so shortening it is one edit rather than one per entry:

   ```nix
   {
     flake.safix.rotation = {
       quarterly.every = "90d";
       weekly.every = "7d";
     };
   }
   ```

   The interval is a positive whole number of hours, days or weeks — `<n>h`, `<n>d` or `<n>w`.
   See [`flake.safix.rotation.<name>.every`](../reference/declarations.md#flakesafixrotationnameevery).

   In `safix.toml` the same policy is a table, and an entry names it in its own declaration:

   ```toml
   [rotation.quarterly]
   every = "90d"

   [profiles.default]
   GRAFANA_SECRET_KEY = { type = "password", generate = true, rotation = "quarterly" }
   ```

2. Opt an entry in, by naming the policy in the entry's own declaration:

   ```nix
   {
     flake.safix.users.alice.private.grafana-secret-key.rotation = "quarterly";
   }
   ```

   The same field exists on a per-host or per-tag override, where it replaces the entry's policy in that scope alone.
   See [`flake.safix.catalogue.<name>.rotation`](../reference/declarations.md#flakesafixcataloguenamerotation).

   The command does the same edit, to the entry's block in that person's declaration file, and commits it:

   ```console
   $ safix rotation set alice grafana-secret-key quarterly
   ```

   `safix rotation unset alice grafana-secret-key` removes the line again.
   Neither form writes a value, encrypts anything or re-wraps anything.
   In `safix.toml`, declare `every = "13w"` under `[rotation.quarterly]`.
   The same commands set or remove `rotation = "quarterly"` on `[profiles.default.grafana-secret-key]` and commit the edit with any change to `.sops.yaml`.

3. Read the deadlines:

   ```console
   $ safix list alice
   ```

   The last column is `ROTATES`.
   Its cell reads `12d 04:12:09` while a value has time left, days alone beyond a year, `due` once the deadline has passed, and `-` for an entry naming no policy.

4. See what a rotation would run, in the order it would run it, without changing anything:

   ```console
   $ safix rotate --due --dry-run
   safix: a rotation would run, in this order:

     alice:
       safix generate --regenerate alice grafana-secret-key

   Nothing was minted, staged or committed.
   ```

   It lists the entries past their deadline, the generators that would re-mint them and every generator reading what they write, and the entries no generator mints, with the `safix set` each needs.
   It mints, stages and commits nothing, needs no identity, and exits zero.

   `--json` prints the same listing as one `rotate-due/1` document on standard output, for a script or a scheduled CI job to act on:

   ```console
   $ safix rotate --due --dry-run --json | jq -c '.due'
   [{"user":"alice","name":"grafana-secret-key","policy":"quarterly","overdueSeconds":0,"producer":"grafana-secret-key"}]
   ```

   `due` names each entry past its deadline, its policy, how many seconds ago the deadline passed and the generator that re-mints it; `runs` holds each person's generator order; `typed` holds the entries no generator mints, which only a person can supply, each with its `safix set` as `remedy`.
   The document carries names, policies and seconds, never a value.
   Its schema is printed by `safix schema rotate-due`, and [JSON output](../reference/json-output.md) describes the envelope every report shares.

5. Mint a new value for what is due:

   ```console
   $ safix rotate --due --yes
   ```

## What a deadline is

The deadline is the value's last recorded write plus the interval its policy declares.
The write is read from the timestamp record safix keeps beside each value, in the clear, which is the same record `list` reads its date columns from.

An entry with a policy and no timestamp record is due at once.
That is the only reading that cannot silently extend a value's life: a deadline that had not started yet would let a policy applied to an old value wait out a whole interval it never spent.

Shortening a policy's interval moves every entry naming it at the next evaluation, and no entry is edited.

## Seeing what is due

`safix list` prints `ROTATES` for every entry, and the picker holds the same column behind Tab, beside `FILE`:

```console
$ safix view alice
```

Inside the picker the countdown ticks: every cell on screen is recomputed on each frame from one clock, so a row crosses into `due` while you watch.
A row past its deadline is drawn red, and that colour outranks the tints for the entry you chose last and the newest one.
See [`view`](../reference/cli/reading-values.md#view).

## What `check` reports

`safix check` reports a value past its deadline as drift, naming the entry, the policy and how long ago the deadline passed:

```console
$ safix check alice
```

The finding is arithmetic over a declared interval and a plaintext timestamp, so `check` opens no ciphertext to produce it and needs no identity.

Each finding carries one remedy rather than two, because the entry already decides which it is.
A generator-backed value is given `safix rotate <user> <name>`.
A value nothing mints is given `safix set <user> <name>`, because only a person can supply it.

## Rotating by hand

The named form rotates one entry now:

```console
$ safix rotate alice grafana-secret-key
```

The value travels exactly the path `safix generate` writes one on: the same sandbox, the same pipe, the same per-generator commit, and the same definition and timestamp records.
What the verb adds is why the generator ran.

Every generator reading the rotated value re-runs, in the plan's own order.
You are shown that set and asked before the first commit, because declining afterwards takes nothing back out of history.
`--yes` answers the question in advance.

The bulk form takes everything past its deadline, for one person or for all of them:

```console
$ safix rotate --due alice
```

It merges the cascades of everything due into one ordered set, announced once.
Nothing due is a quiet success: it says so and exits zero.

A value no generator declares is not minted here.
The named form refuses and names `safix set`.
`--due` lists every due entry no generator mints, with the `safix set` each one needs, and exits zero, because refusing over one would leave the values it could mint unminted.

## Change a password at the service

On Ubuntu, [check bubblewrap and AppArmor](generators.md#ubuntu-and-bubblewrap) before starting a rotation without Nix.

A single-password service stops accepting the old login as soon as the change takes effect.
**Clients will fail to reconnect until you deploy the new value.**
Reserve a maintenance window or use a service that can keep two credentials valid.
Use one durable checkout as the only writer, including for timers, and a machine that keeps plaintext out of swap.
The lock coordinates commands in this checkout, not writers in other clones.

Rotate a key pair by declaring the public half as a generator output.
For example, with a `PEER` output, the service scripts read `"$old_peer"` and `"$new_peer"` alongside `"$old"` and `"$new"`.
The saved credential encrypts all parts together, including the public key, until verification succeeds.
Use `safix get --pending alice peer` to inspect that part before promotion and `safix get --previous alice peer` to recover it before retirement.
A multi-part rotation uses record version 2; use a current safix in every checkout before starting one.
Single-part rotations keep version 1.

For a separate administrator password, add `uses = ["ADMIN"]` to the service table and read it once from `"$use_admin"` in each service script.
Give the administrator credential to the rotating person, not the machines that use the login.
Changing the administrator password does not regenerate this credential.

For an empty entry, declare a `create` script alongside `change` before running `safix rotate`.
Safix commits the first candidate before calling `verify` without old files.
Return `none` only for confirmed absence, `new` when that candidate works, and exit unsuccessfully for anything uncertain.
Only `none` triggers `create`; after a lost reply retry the same command, not a manual installation.
There is no old credential to retain or fall back to.

### Rotate a database login without a script

Use an existing login or create one before declaring a generator.
Choose a unique temporary password using letters and digits.
In PostgreSQL use the password prompt in `psql`: `\password blue` for the role named `blue`.
For MariaDB ask the administrator to set the initial password through a protected channel.
SQL containing that password can appear in the server process list, logs, backups and client history.
Treat it as exposed until the first rotation invalidates it; never reuse it.
Store that same password with `safix set` as shown below, add the generator, then run `safix rotate`.

Connect directly to the database.
A connection pooler may cache logins, and neither clearing a PostgreSQL password with `PASSWORD NULL` nor changing a MariaDB password ends an existing session.
For PostgreSQL require SCRAM, not `trust`.
Set the server's `lc_messages` to `C`: the client reports a rejected login in the server language without a stable error code.
Safix tests each account with a random wrong password and refuses a connection that accepts it.
Allow for failed logins when configuring lockout policies and monitoring.
Lock waits are limited to three seconds and statements to eight seconds in the client session.
For MariaDB the only supported method is `mysql_native_password`; use a script for other methods or a combination of methods.
Safix changes the password, not the authentication method.
Any host other than `127.0.0.1` or `::1`, including `localhost`, requires a server certificate that matches that name and chains to the system CA bundle.
Only use loopback on a trusted machine.
The examples use disposable servers.

Without Nix install the tools below and put their executables on the system search path.
With a flake safix asks Nix for the client and its tools.

| System | PostgreSQL (`psql`) | MariaDB (`mariadb`, `openssl`, `od`, `tr`) |
| --- | --- | --- |
| Debian or Ubuntu | `postgresql-client` | `mariadb-client openssl coreutils` |
| Fedora | `postgresql` | `mariadb openssl coreutils` |
| Alpine | `postgresql-client` | `mariadb-client openssl coreutils` |
| Homebrew | `libpq` | `mariadb openssl@3` and the system `od` and `tr` |

On macOS install the Command Line Tools for Xcode (`xcode-select --install`) for `otool`, which finds the Homebrew library links used by these clients.
For the keg-only formulae put `$(brew --prefix libpq)/bin` and `$(brew --prefix openssl@3)/bin` before the system directories on `PATH`.

When Debian or Ubuntu points `psql` at `pg_wrapper`, the built-in client bypasses the wrapper and its cluster configuration.
On these systems and Alpine, safix selects the highest numbered client at `/usr/lib/postgresql/<n>/bin/psql` or `/usr/libexec/postgresql<n>/psql`.
The executable and every parent directory must belong to root and not be writable by group or others.
Only that file is mounted from Alpine's `libexec` tree.

For a single PostgreSQL login, create a role named `blue` with permission to connect to `postgres` and change its own password.
Set its initial password interactively with `\password blue` in `psql`.
Declare `TOKEN = { held_by = "alice" }` under `[profiles.default]`, commit, run `safix fix --yes`, then enter the same password at `safix set alice token`.
Replace that declaration with these tables:

```toml
[profiles.default.TOKEN]
held_by = "alice"
type = "hex"
[profiles.default.TOKEN.generate.service]
type = "postgresql"
[profiles.default.TOKEN.generate.service.database]
host = "127.0.0.1"
port = 5432
logins = ["blue"]
```

For a single MariaDB account change the service type to `mariadb`, use port 3306 and add `account = "127.0.%"` under `database` if this is the host pattern in the account grant.
The host in `CURRENT_USER()` must match it exactly.
Neither single login needs an administrator.
Commit the change, sign the rules if required, run `safix rotate alice token`, then deploy and reconnect immediately.

To keep working during deployment use two accounts with the same application grants, for example `blue` and `green`.
Use a separate administrator, `carol`, that can change both passwords.
For MariaDB this requires `UPDATE` on `mysql.*` and a way to inspect the accounts (`SELECT` on `mysql.global_priv`).
These grants give broad access to the privilege tables; restrict the administrator to the rotation machine.
For PostgreSQL use `CREATEROLE` and membership with `ADMIN OPTION` on both nonsuperuser roles.

Start with `TOKEN`, `LOGIN` and `ADMIN` held by alice without a generator.
Commit and run `safix fix --yes`.
Use `safix set alice token` for the current password, `safix set alice login` for the current login name, and `safix set alice admin` for the administrator password.
Keep the declarations of `LOGIN` and `ADMIN` and replace `TOKEN` with these tables:

```toml
[profiles.default.TOKEN]
held_by = "alice"
type = "hex"
[profiles.default.TOKEN.generate.files.LOGIN]
output = "login"
[profiles.default.TOKEN.generate.service]
type = "mariadb"
uses = ["ADMIN"]
[profiles.default.TOKEN.generate.service.database]
host = "127.0.0.1"
port = 3306
account = "127.0.%"
logins = ["blue", "green"]
administrator = "carol"
```

For PostgreSQL change the service type to `postgresql`, use port 5432 and remove `account`.
Commit, sign if required and run `safix rotate alice token`.
Deploy both `token` and `login` together and test a fresh connection.
Only then run `safix rotate --retire alice token`.
This invalidates the other password without dropping the login or disconnecting live sessions.
On the next rotation the roles switch back.

The clients send a verifier rather than the new password in SQL.
The verifier can still appear in logs; restrict access to statement logs, snapshots and backups.
Use only fresh random passwords and keep them out of interactive SQL.

### PostgreSQL with a custom script

Start with a [project without Nix](../tutorials/first-secret-without-nix.md), a disposable PostgreSQL server on `127.0.0.1:5432`, and Python 3 with `psycopg2` installed for the system interpreter.
Use a fresh test database with SCRAM password authentication for TCP connections, not `trust` or a connection pool.
As the administrator, run `CREATE ROLE blue LOGIN;` in `psql`, then `\password blue` to set a password interactively.
The role needs to connect to `postgres` and change its own password, not administer other roles.

Add `DB_PASSWORD = { held_by = "alice" }` under `[profiles.default]` in `safix.toml`.
Save and commit the declaration, run `safix fix --yes`, then enter the same password at `safix set alice db_password`.
Check that the application can connect using the stored value before proceeding.
Replace the `DB_PASSWORD` line with the following tables, placing them after the other entries.

```toml title="modules/flake/checks/declaration-file/fixtures/guide-rotating-secrets/safix.toml#postgres"
[profiles.default.DB_PASSWORD]
held_by = "alice"
type = "hex"
[profiles.default.DB_PASSWORD.generate]
bytes = 32
[profiles.default.DB_PASSWORD.generate.service]
network = true
runtime_inputs = ["python3"]
verify = '''python3 - <<'PY'
import os, psycopg2 as pg
def works(key):
    try:
        with open(os.environ[key]) as f:
            pg.connect(host='127.0.0.1', dbname='postgres', user='blue',
                       password=f.read(), connect_timeout=5).close()
        return True
    except pg.OperationalError as e:
        if 'password authentication failed' in str(e): return False
        raise SystemExit('cannot verify login') from None
a, b = works('old'), works('new')
if not (a or b): raise SystemExit(1)
print('both' if a and b else 'old' if a else 'new')
PY'''
change = '''python3 - <<'PY'
import os, psycopg2 as pg
from psycopg2.extensions import encrypt_password
with open(os.environ['old']) as f: old = f.read()
with open(os.environ['new']) as f: new = f.read()
def login():
    return pg.connect(host='127.0.0.1', dbname='postgres', user='blue',
                      password=old, connect_timeout=5)
with login() as db, db.cursor() as cur:
    cur.execute('SELECT pg_advisory_xact_lock(4071)')
    login().close()
    digest = encrypt_password(new, 'blue', db, 'scram-sha-256')
    cur.execute('ALTER ROLE blue PASSWORD %s', (digest,))
PY'''
```

Use English server messages for this example: only an explicit wrong password counts as rejection.
The transaction takes a lock and tests the old password again, so a late request cannot overwrite a later rotation.
For a remote service require certificate and hostname verification and bound the service's lock and statement times.
Keep credentials and password hashes out of server logs.

```console
$ git commit -m 'Rotate the database login at PostgreSQL' -- safix.toml
$ safix rotate alice db_password
```

In a signed project approve the new rules with `safix sign --declarations` before rotating.
Safix commits a pending value encrypted to the same readers before changing PostgreSQL.
It tries both logins again after the change and promotes the candidate only when just the new password works.
Deploy the resulting revision, reload the application and test a fresh connection.
A second `safix rotate alice db_password` after success requests another change.

### Keep both credentials until deployment with custom scripts

For two accounts, store the login and password together in one entry.
Use a `command` generator to read the old login from `"$old"`, choose the other login and print the new credential on standard output.
Declare `retire` beside `change` and `verify`.
Have `change` enable the other login without disabling the first and have `retire` invalidate only the old credential.
Guard both writes against delayed repeats at the service, not just in the script.
`verify` must test both logins and print exactly `old`, `new` or `both` with success status.
If neither works or the answer is uncertain, exit unsuccessfully.

Run `safix rotate alice db_login` and wait for `both` to be confirmed.
Deploy the promoted revision with `safix deploy` or rebuild each machine as usual, including any vault lock update.
Restart or reload every client, including scheduled jobs, and confirm fresh connections use the new login.
Only then run `safix rotate --retire alice db_login`.
Safix records that decision before running `retire` and removes the previous value from the live tree only after verifying `new`.
Git history and backups still hold encrypted copies.
Without explicit authorization, neither deployment nor a timer retires the previous credential.

If the server issues tokens itself, give the `command` generator its own `network = true`, omit `change` and declare `retire`.
Issuing a token must leave the old one valid.
Name each issuance so you can list tokens at the service by project and creation time.
An interruption between issue and commit can leave an unused token: compare the list with the active and saved token identifiers before revoking unused ones.

### Finish deployment

For standalone machines configured for SSH deployment, run:

```sh
safix rotate --due --deploy --yes
```

Safix updates outgoing store mappings and reopens the stores to check the copies.
It deploys to one machine first, checks that installation, then continues through the other machines.
It checks the installed ciphertext and the results of required restarts and reloads.
Safix cannot observe people who read the value with `get` or `run`, or clients that keep it in memory.
If you must check those clients yourself, keep retirement manual.

Automatic retirement requires two promises from you.
First, no personal installation and no manual call to `get` or `run` relies on this credential.
Second, each running client must either restart or reload when its file changes, or reopen the file before it needs the credential again.
If you cannot promise both, leave out the setting and use `safix rotate --retire` after checking clients yourself.

For clients with restart or reload units, put this in the entry's `safix.toml` table **before** rotating:

```toml
automatic_retirement = { after = "24h", machine_stores_only = true }
```

In Nix, use `automaticRetirement = { after = "24h"; machineStoresOnly = true; };`.
If the clients reopen the file instead, include `readers_reopen_file = true` (`readersReopenFile = true;` in Nix).
This setting is incompatible with a declared restart or reload.

Safix requires a retirement script or two alternating database logins.
Every encrypted part needs an installing machine and must have no known personal installation.
For a login pair, share both the login and the password with the machine and declare the client unit on both entries.
Safix waits for confirmation of both before retiring the old login.
It checks units on secrets, conversions and templates.
A successful restart or reload does not prove that a client dropped its cached password.
If a client can keep using the old password after reporting success, check its login yourself and retire manually.
It commits the machine names, ciphertext digests and evidence of uninterrupted installation with the time of the last confirmation, then reports when to retry.
Run the same command after that time.
If a NixOS or nix-darwin machine still has the previous ciphertext, safix names it and reports that it is waiting for a rebuild.
Rebuild the named machines with your usual tool, including any vault lock update.
If retirement is pending, repeat the command.
For a single login or a service without retirement, the new value is already live.
Run `safix deploy --status web` after rebuilding `web` and look for `values current`.
The full system comparison stays `unknown` without a bundle fingerprint.
Do not repeat a named rotation to check delivery: once the machine has the new value, that would change the password again.
If a standalone installation or a restart failed, correct the problem and run `safix deploy web` and `safix deploy --status web`.
For a failed store copy, run `safix audit` and check that the mapping sends the new value out of safix.
Use `safix sync <target> <mapping>` to finish that copy.
You can repeat `--due --deploy` to finish delivery without rotating again before the deadline.
This wait is not a failed rotation.
A rollback after confirmation, a failed restart or an unreachable machine is a failure and prevents retirement.
Safix checks the machines and copies again before authorizing retirement.
The delay gives clients time to switch; the fresh confirmations protect them, not the clock.
The delay uses the operator’s wall clock.
If it reads earlier than the saved confirmation, safix starts the delay again.
A clock that jumps forward between runs can shorten the delay.
An unreachable machine blocks retirement but does not erase the confirmation.
A rollback invalidates the wait, even if the same bytes are later installed again.
An unrelated deployment preserves the wait if the machine can still prove continuous installation.
On NixOS, nix-darwin and System Manager a reboot can select a different generation, so the machine must confirm again and the waiting period starts over.
On standalone macOS the wait also starts over because safix cannot distinguish a launchd job restart from a system startup.
A standalone Linux machine keeps its confirmation only if the startup job successfully reinstalls the same deployment from its unchanged index.
Across boots, safix checks the index contents, inode and change time, because a filesystem such as Btrfs can assign a new device number at startup.
Replacing the index, even with an identical copy, starts a new wait.
If the job never ran, failed or was interrupted, `host status --json` has no installation to report.
Run `safix deploy --status web` for the affected machine, repair the startup job there and restart the services that read the credential.
If retirement is pending, retry `rotate --deploy` to start a new waiting period.
Do not roll back, redeploy or edit a mapped store during the final checks and retirement: there is no lock shared by the service, machines and stores.

Use `safix rotate --deploy alice db_login` for a named rotation.
An open service change takes priority.
If delivery is incomplete, safix offers to deliver the existing value instead of making another.
Once everything agrees, repeating the named command starts another rotation, even if you missed the previous success message.
Use `--due --deploy` in retry loops.
Add `--push` only if you want to push local commits to the branch's upstream, including a confirmation awaiting retirement.
If the push fails, reconcile the branch and retry `git push` without force.


### Recover after an interruption

Retry the same command in the same checkout after fixing connectivity, disk space or the failed commit.
Do not discard the checkout or check out an older revision.
`safix list` and `safix check` show which step is open and what to run next.
A pending change fails `check` because clients may already have lost access.
Keeping a previous credential during deployment is normal and does not by itself fail the check.
`safix merge` can combine a rotation with another entry's edit in the same document.
If both branches changed the rotating entry or its records, stop and reconcile the two versions with the service before merging.
The next run checks the saved files against Git and asks the service which credential works before deciding whether to repeat a change.
An unrelated commit does not stop recovery, but a conflicting edit to a rotation file does.
Preserve that edit separately before restoring the named file and its index entry.
If Git reports a lock, establish that its owner is gone before resolving it.
`safix rotate --due --yes` resumes a pending change or an authorized retirement even when the deadline has not passed.
While a previous credential awaits retirement, it reports that fact instead of issuing another one.

If a script is wrong, correct it in the declaration, commit the correction and retry with the same candidate.
In a signed project, review and sign the corrected rules with `safix sign --declarations` first.
If you removed `generate.service`, restore it at the original entry before retrying.
To cancel a pending change, first ensure no delayed request can apply it later.
Run `safix rotate --abandon alice db_login`.
This removes the candidate without changing the timestamp only if `verify` confirms that just the old credential works.
If the new credential works too, finish rotation and deployment instead.

You can still change readers during deployment.
Review the recipients, run `safix fix --yes` and commit the current and saved credentials together if `fix` left the changes for you to review.
Changing recipients cannot take back a value someone already knows.

Only the current value goes to consumers.
For manual recovery, pipe `safix get --pending alice db_login` or `safix get --previous alice db_login` directly to a trusted client.
Both have the same access log and reason requirements as `get`.
Service scripts receive read-once paths `"$old"` and `"$new"`; never pass their contents as arguments or log them.
Safix masks both values and common encodings in diagnostic output, but not arbitrary transformations or parts such as the password alone in a combined login.
Review scripts as trusted code before granting network access.

## The workstation timer

For a service with only one password, `--due` reports the entry and the command to run by hand instead of starting a change.
Set `unattended = true` in the service table only if clients can tolerate a gap until deployment.
This setting does not prevent the timer from finishing an already pending change.

The home-manager profile installs a systemd user timer on Linux or a launchd agent on macOS to run `safix rotate --due --yes`:

```nix
{
  safix.rotation = {
    enable = true;
    repository = "/home/alice/fleet";
    onCalendar = "Mon *-*-* 03:00:00";
    environment.SOPS_AGE_KEY_FILE = "/home/alice/.config/sops/age/keys.txt";
  };
}
```

To declare the same job in the NixOS or nix-darwin module instead, add `safix.rotation.account = "alice";` to the example.
Choose one scheduler per checkout.
Each option is described in [Profile options](../reference/profile-options.md#scheduled-rotation).
The timer is off by default and independent of `safix.enable`: this is the workstation where the declarations and your git identity are, and a machine that only consumes secrets holds neither.

`repository` is the mutable working tree the unit runs in, as an absolute path in a string rather than a nix path, so the repository is not copied into the nix store.
Linux takes a systemd `OnCalendar` expression and catches up on missed runs.
On a Mac use the paths under `/Users/alice` instead of `/home/alice` and a [schedule launchd can express](../reference/profile-options.md#safixrotationoncalendar).
Home-manager checks the scheduled generators, including their tools and staging requirements, during activation.

Without Nix, use [`safix host setup` with `--user --rotate`](../reference/cli/hosts.md) on a Mac, Linux with a systemd user manager, or Alpine with OpenRC and `crond`.
Configure `safix.rotation.notify` in the module or pass `--notify '["/home/alice/bin/report-rotation"]'` at setup to receive a [public JSON report](../reference/cli/generating-and-rotating.md#rotate) when the run fails or needs a person.
The notifier runs as the same user and receives only public arguments.
Do not put credentials in those arguments.

For an unattended server, give a dedicated unprivileged account its own checkout, identity and Git author.
On systemd, enable lingering for the account with `loginctl enable-linger alice` and enable its user timer.
On OpenRC, enable and start `crond`; setup adds a daily job at 03:17 local time to the account's crontab.
A launchd agent on a Mac requires a login session.
Anyone who can change executable declarations in the checkout can run programs as this account.
In signed projects, approve changed rules before the scheduled job runs.

The identity in `environment` must decrypt without a prompt and without a card.
A unit has no terminal and no pinentry, so a rotation needing either fails the unit with the underlying refusal rather than hanging, and leaves the repository uncommitted.
Put a key file's path here, never a value: this attribute set is rendered into the world-readable nix store.

The timer commits locally and pushes nothing.
Reviewing the commits and pushing them are yours, and the machines take the rotated values on their next rebuild.
A timer can still change a password at a service before anyone pushes or deploys the new value.
Schedule single-password rotations only when someone can deploy the change immediately.

## What can go wrong

- `safix::service_rotation` — safix could not confirm the service state or safely save a credential.
  [Recover in the same checkout](#recover-after-an-interruption).
- `safix::unknown_rotation_policy` — `rotation set` was given a policy the declarations do not define.
  It lists the ones they do, and refuses before reading anything, because an entry naming an undeclared policy is refused at the next evaluation.
- `safix::unknown_name` and `safix::unknown_user` — the entry or the person named is not declared.
- `safix::no_entry_declaration` — the entry is declared somewhere other than that person's own declaration file, or computed rather than written.
  Edit it by hand.
- `safix::unparsable` — the declaration file is not in a shape the editor can rewrite.
  The file is put back as it was.
- `safix::uncommitted_changes` — the tree is dirty.
  Both verbs refuse one, which is why a timer firing over uncommitted work fails visibly and rotates nothing.
- `safix::no_generator` — `safix rotate <user> <name>` was given a value no generator declares.
  `safix set` is the remedy, and `--due` reports the same entry rather than refusing over it.
- `safix::cascade_declined` — you were shown the downstream generators the rotation would re-run, and declined.
  Nothing ran.
- `safix::actor_undeclared` — the commit identity the repository resolves is not a person the declarations name, or not one of the managers an organization declares for this person.

Every code is listed in [Refusals](../reference/refusals.md).
