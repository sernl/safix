use super::{Api, GET, PENDING, PREVIOUS, RETIRE, ROTATE, TIMER, project, token};
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn isolated(root: &Path, program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", root)
        .env("LC_ALL", "C")
        .current_dir(root)
        .stdout(Stdio::null());
    cmd
}

fn socket_user() -> String {
    let id = Command::new("id").arg("-un").output().unwrap();
    assert!(id.status.success());
    String::from_utf8(id.stdout).unwrap().trim_end().to_owned()
}

fn start(root: &Path, pg: bool, port: u16) -> Server {
    let (mut init, mut server) = if pg {
        let mut init = isolated(root, "initdb");
        init.args([
            "-D",
            "db",
            "--auth-local=trust",
            "--auth-host=scram-sha-256",
            "-U",
            "alice",
            "--no-locale",
        ]);
        let mut server = isolated(root, "postgres");
        server
            .args(["-D", "db", "-h", "127.0.0.1", "-p", &port.to_string(), "-k"])
            .arg(root)
            .args(["-c", "log_statement=all"]);
        (init, server)
    } else {
        let mut init = isolated(root, "mariadb-install-db");
        init.args(["--no-defaults", "--skip-test-db"])
            .arg(format!("--auth-root-socket-user={}", socket_user()))
            .arg(format!("--datadir={}/db", root.display()));
        let mut server = isolated(root, "mariadbd");
        server
            .args([
                "--no-defaults",
                "--bind-address=127.0.0.1",
                "--skip-name-resolve",
                "--general-log",
                "--slow-query-log",
                "--long-query-time=0",
            ])
            .arg(format!("--log-bin={}/bin", root.display()))
            .arg(format!("--general-log-file={}/server.log", root.display()))
            .arg(format!("--slow-query-log-file={}/slow.log", root.display()))
            .arg(format!("--port={port}"))
            .arg(format!("--datadir={}/db", root.display()))
            .arg(format!("--socket={}/db.sock", root.display()))
            .arg(format!("--pid-file={}/db.pid", root.display()));
        (init, server)
    };
    assert!(init.status().unwrap().success());
    let stderr = if pg {
        Stdio::from(std::fs::File::create(root.join("server.log")).unwrap())
    } else {
        Stdio::null()
    };
    let mut child = Server(server.stderr(stderr).spawn().unwrap());
    let clock = Instant::now();
    loop {
        assert!(child.0.try_wait().unwrap().is_none(), "server exited");
        let mut probe = admin(root, pg, port);
        let result = probe.stdin(Stdio::null()).output().unwrap();
        if result.status.success() {
            break;
        }
        assert!(
            clock.elapsed() < Duration::from_secs(30),
            "admin login: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

fn admin(root: &Path, pg: bool, port: u16) -> Command {
    if pg {
        let mut cmd = isolated(root, "psql");
        cmd.args([
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "alice",
            "-p",
            &port.to_string(),
            "-d",
            "postgres",
            "-h",
        ])
        .arg(root);
        cmd
    } else {
        let mut cmd = isolated(root, "mariadb");
        cmd.args(["--no-defaults", "--protocol=socket"])
            .arg(format!("--user={}", socket_user()))
            .arg(format!("--socket={}/db.sock", root.display()));
        cmd
    }
}

fn seed(root: &Path, pg: bool, port: u16) {
    let mut cmd = admin(root, pg, port)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = cmd.stdin.take().unwrap();
    for (name, initial) in [("blue", "initial"), ("green", "inactive")] {
        if pg {
            writeln!(input,"DROP ROLE IF EXISTS {name}; CREATE ROLE {name} LOGIN SUPERUSER PASSWORD '{initial}';").unwrap();
        } else {
            writeln!(input,"CREATE OR REPLACE USER '{name}'@'127.0.0.1' IDENTIFIED BY '{initial}'; GRANT ALL ON *.* TO '{name}'@'127.0.0.1';").unwrap();
        }
    }
    drop(input);
    assert!(cmd.wait().unwrap().success());
}

// These are operator scripts, not drivers built into safix. The fixture
// accounts have administrative rights only inside the disposable cluster.
const CLIENT: &str = r#"import sys,os,secrets
engine,port,op = sys.argv[1:]
pg = engine == 'pg'
if pg: import psycopg2 as driver
else: import pymysql as driver

def credential(key):
    with open(os.environ[key]) as f: return f.read().split(':')

def login(user,password):
    try:
        opts = dict(host='127.0.0.1', port=int(port), user=user, password=password, connect_timeout=3)
        if pg: return driver.connect(dbname='postgres',sslmode='disable',**opts)
        return driver.connect(**opts)
    except driver.OperationalError as error:
        if pg and 'password authentication failed' in str(error): return None
        if not pg and error.args[0]==1045: return None
        raise SystemExit('cannot contact test database') from None

old = credential('old')
new = credential('new')
if op == 'verify':
    a,b = login(*old),login(*new)
    if not (a or b): raise SystemExit(1)
    print('both' if a and b else 'old' if a else 'new')
else:
    name,password = new if op=='change' else (old[0],secrets.token_hex(32))
    assert name in ('blue','green')
    assert password.isalnum()
    conn = login(*(old if op=='change' else new))
    cursor = conn.cursor()
    if pg:
        from psycopg2.extensions import encrypt_password
        verifier = encrypt_password(password,name,conn,'scram-sha-256')
        cursor.execute('ALTER ROLE '+name+' PASSWORD %s',(verifier,))
    else:
        import subprocess
        def digest(data):
            return subprocess.run(['openssl','dgst','-sha1','-binary'],input=data,stdout=subprocess.PIPE,check=True).stdout
        verifier='*'+digest(digest(password.encode())).hex().upper()
        cursor.execute("SET PASSWORD FOR '"+name+"'@'127.0.0.1' = %s",(verifier,))
    conn.commit()
"#;

fn declaration(api: &Api, pg: bool, port: u16) -> String {
    let engine = if pg { "pg" } else { "maria" };
    let hook = |operation: &str| {
        format!(
            "python3 - {engine} {port} {operation} <<'PY'\n{CLIENT}PY\ncurl -fsS --max-time 5 -d done http://{}/checkpoint > /dev/null",
            api.socket.local_addr().unwrap()
        )
    };
    let username = if api.overlap {
        r#"case $(cat "$old") in blue:*) printf green:;; green:*) printf blue:;; *) exit 1;; esac"#
    } else {
        "printf blue:"
    };
    let retire = if api.overlap {
        format!("retire = '''{}'''", hook("retire"))
    } else {
        String::new()
    };
    format!(
        r#"type = "command"
[profiles.default.TOKEN.generate]
runtime_inputs = ["coreutils", "openssl"]
command = '''{username}
printf %s "$(openssl rand -hex 24)"'''
[profiles.default.TOKEN.generate.service]
network = true
unattended = true
runtime_inputs = ["python3", "curl", "openssl"]
verify = '''{}'''
change = '''{}'''
{retire}
"#,
        hook("verify"),
        hook("change")
    )
}

fn configure_server(root: &Path, pg: bool, port: u16) {
    let sql = if pg {
        r"DROP ROLE IF EXISTS blue, green, carol;
CREATE ROLE carol LOGIN CREATEROLE PASSWORD 'controlCanary47';
CREATE ROLE blue LOGIN PASSWORD 'originalCanary58';
CREATE ROLE green LOGIN PASSWORD 'inactive';
GRANT blue,green TO carol WITH ADMIN OPTION;
"
    } else {
        r"DROP USER IF EXISTS 'blue'@'127.0.0.1','green'@'127.0.0.1';
CREATE OR REPLACE USER 'carol'@'127.0.%' IDENTIFIED BY 'controlCanary47';
CREATE OR REPLACE USER 'blue'@'127.0.%' IDENTIFIED BY 'originalCanary58';
CREATE OR REPLACE USER 'green'@'127.0.%' IDENTIFIED BY 'inactive';
GRANT SELECT ON mysql.global_priv TO 'carol'@'127.0.%';
GRANT UPDATE ON mysql.* TO 'carol'@'127.0.%';
"
    };
    execute_sql(root, pg, port, sql);
}

fn guide_config(pg: bool, pair: bool, port: u16) -> String {
    let path = std::env::var_os("SAFIX_TEST_DATABASE_GUIDE").unwrap_or_else(|| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/guides/rotating-secrets.md"
        )
        .into()
    });
    let guide = std::fs::read_to_string(path).unwrap();
    let section = guide
        .split_once("### Rotate a database login without a script")
        .unwrap()
        .1;
    let table = section
        .split("```toml\n")
        .nth(if pair { 2 } else { 1 })
        .unwrap()
        .split_once("```")
        .unwrap()
        .0;
    let mut config = table.split_once("type = ").unwrap().1.to_owned();
    config.insert_str(0, "type = ");
    config = config
        .replace("port = 5432", &format!("port = {port}"))
        .replace("port = 3306", &format!("port = {port}"));
    if pg && pair {
        config = config
            .replace("mariadb", "postgresql")
            .replace("account = \"127.0.%\"\n", "");
    } else if !pg && !pair {
        config = config.replace("postgresql", "mariadb");
        config.push_str("account = \"127.0.%\"\n");
    }
    config
}

fn database_project(pg: bool, port: u16, pair: bool) -> super::Fixture {
    let mut config = guide_config(pg, pair, port);
    let f = project("", "originalCanary58", "");
    let path = f.repo.join("safix.toml");
    let base = std::fs::read_to_string(&path).unwrap();
    if pair {
        let entries = "[profiles.default.LOGIN]\nheld_by = \"alice\"\n[profiles.default.ADMIN]\nheld_by = \"alice\"\n";
        std::fs::write(&path, format!("{base}{entries}")).unwrap();
        super::commit(&f);
        for (key, seed) in [("login", "blue"), ("admin", "controlCanary47")] {
            f.run_env(&["set", "alice", key], Some(seed), &[])
                .expect_success("seed pair");
        }
        config.push_str(entries);
    }
    std::fs::write(path, base + &config).unwrap();
    super::commit(&f);
    f
}

fn builtin(root: &Path, pg: bool, port: u16, pair: bool) {
    configure_server(root, pg, port);
    let f = database_project(pg, port, pair);
    let mut previous = token(&f, GET);
    for next in ["green", "blue"] {
        f.run(ROTATE)
            .expect_success("rotate with the database client");
        let installed = token(&f, GET);
        assert!(!installed.eq(&previous));
        if pair {
            assert!(token(&f, &["get", "alice", "login"]).eq(next));
            assert!(token(&f, PREVIOUS).eq(&previous));
            f.run(RETIRE).expect_success("retire the other login");
        }
        f.run(PREVIOUS).expect_refusal("no retained password");
        let logs: &[&str] = if pg {
            &["server.log"]
        } else {
            &["server.log", "slow.log", "bin.000001"]
        };
        for name in logs {
            let log = std::fs::read(root.join(name)).unwrap();
            assert!(
                !log.is_empty()
                    && !log
                        .windows(installed.len())
                        .any(|s| s == installed.as_bytes()),
                "candidate in {name} or log disabled"
            );
        }
        previous = installed;
    }
}

fn execute_sql(root: &Path, pg: bool, port: u16, sql: &str) {
    let mut child = admin(root, pg, port)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(sql.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

fn authentication(root: &Path, port: u16, trust: bool) {
    let method = if trust { "trust" } else { "scram-sha-256" };
    std::fs::write(
        root.join("db/pg_hba.conf"),
        format!("local all all trust\nhost all all 127.0.0.1/32 {method}\n"),
    )
    .unwrap();
    execute_sql(root, true, port, "SELECT pg_reload_conf();");
    let clock = Instant::now();
    loop {
        let status = isolated(root, "psql")
            .args([
                "-X",
                "-w",
                "-h",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "-U",
                "blue",
                "-d",
                "postgres",
                "-c",
                "SELECT 1",
            ])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        if status.success() == trust {
            return;
        }
        assert!(clock.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn refuse_trust(root: &Path, port: u16) {
    configure_server(root, true, port);
    let f = database_project(true, port, false);
    let empty = project(&guide_config(true, false, port), "", "");
    authentication(root, port, true);
    empty
        .run(ROTATE)
        .expect_refusal("no stored password")
        .says("\\password")
        .says("safix set alice token")
        .says("safix rotate alice token");
    assert!(!empty.repo.join(super::RECORD).exists());
    f.run(ROTATE)
        .expect_refusal("trust before preparation")
        .says("does not check passwords");
    assert!(!f.repo.join(super::RECORD).exists());
    authentication(root, port, false);
    Api::new(false).execute(&f, ROTATE, Some(3), false, true);
    let pending = token(&f, PENDING);
    authentication(root, port, true);
    f.run(ROTATE)
        .expect_refusal("trust on resume")
        .says("does not check passwords");
    assert!(token(&f, GET).eq("originalCanary58") && token(&f, PENDING) == pending);
    authentication(root, port, false);
    f.run(ROTATE)
        .expect_success("resume after restoring password authentication");
    assert!(token(&f, GET).eq(&pending));
}

fn interrupted(root: &Path, pg: bool, port: u16, pair: bool) {
    configure_server(root, pg, port);
    let f = database_project(pg, port, pair);
    let mut api = Api::new(pair);
    // Checkout, index, commit: first the saved candidate, then promotion.
    for barrier in 1..=6 {
        let previous = token(&f, GET);
        api.execute(&f, ROTATE, Some(barrier), false, true);
        f.run(ROTATE).expect_success("recover database rotation");
        let current = token(&f, GET);
        assert!(!previous.eq(&current));
        if pair {
            assert!(previous.eq(&token(&f, PREVIOUS)));
            // The same three barriers for the retirement decision and cleanup.
            api.execute(&f, RETIRE, Some(barrier), false, true);
            f.run(RETIRE).expect_success("recover database retirement");
            assert!(current.eq(&token(&f, GET)));
        }
        assert!(!f.repo.join(super::RECORD).exists());
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
    #[cfg(target_os = "linux")]
    lost_replies(&f, &mut api);
}

#[cfg(target_os = "linux")]
fn find(name: &str) -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
        .unwrap()
}

#[cfg(target_os = "linux")]
fn observed_rotation(f: &super::Fixture) -> Command {
    // The outer process cannot read environ across a user namespace. Inspect
    // exported values at each client call inside it, and original argv outside.
    let probe = r#"set -eu
args=("$@")
if [[ ${args[-1]} == *'pg_settings()'* ]]; then
    entry='query() {'
    script=${args[-1]}
    [[ $script == *"$entry"* ]] || exit 96
    audit='
        local exported
        export INSPECTION_SENTINEL=synthetic_export
        exported=$(export -p)
        unset INSPECTION_SENTINEL
        [[ $exported == *synthetic_export* ]] || exit 98
        for sensitive in "$authority" "$current" "${candidate:-}"; do
            if [[ -n $sensitive && $exported == *"$sensitive"* ]]; then exit 99; fi
        done
    '
    args[-1]="${script%%"$entry"*}$entry$audit${script#*"$entry"}"
fi
exec "@bwrap@" "${args[@]}"
"#;
    let launcher = f.work.join("tmp").join("inspect-client");
    std::fs::write(
        &launcher,
        format!(
            "#!{}\n{}",
            find("bash").display(),
            probe.replace("@bwrap@", find("bwrap").to_str().unwrap())
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &launcher,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let mut cmd = f.command(ROTATE);
    cmd.env("SAFIX_BWRAP", launcher);
    cmd
}

// Hold the return from the real sandbox, after the database call finished.
// Only the checkpoint acknowledgement travels over this separate connection.
#[cfg(target_os = "linux")]
fn lost_replies(f: &super::Fixture, api: &mut Api) {
    let launcher = f.work.join("tmp").join("hold-reply");
    std::fs::write(&launcher, format!("#!{}\nset -eu\n'{}' \"$@\"\n'{}' -fsS --max-time 5 -d done http://{}/checkpoint >/dev/null\n",find("bash").display(),find("bwrap").display(),find("curl").display(),api.socket.local_addr().unwrap())).unwrap();
    std::fs::set_permissions(
        &launcher,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let command = |args: &[&str]| {
        let mut cmd = f.command(args);
        cmd.env("SAFIX_BWRAP", &launcher);
        cmd
    };
    // Probe, preflight, verify, change, verify. Retirement has no preflight.
    for (step, retirement) in (2..=5).zip(1..=4) {
        let previous = token(f, GET);
        api.serve(f, command(ROTATE), Some(step), false);
        let pending = if step == 2 {
            assert!(!f.repo.join(super::RECORD).exists());
            None
        } else {
            Some(token(f, PENDING))
        };
        assert!(token(f, GET).eq(&previous));
        f.run(ROTATE).expect_success("recover lost database reply");
        let current = token(f, GET);
        assert!(!current.eq(&previous) && pending.is_none_or(|p| current.eq(&p)));
        if api.overlap {
            if step != 2 {
                api.serve(f, command(RETIRE), Some(retirement), false);
                assert!(token(f, PREVIOUS).eq(&previous));
            }
            f.run(RETIRE)
                .expect_success("recover lost retirement reply");
        }
        assert!(!f.repo.join(super::RECORD).exists());
    }
}

fn refuse_plugin(root: &Path, port: u16) {
    configure_server(root, false, port);
    let f = database_project(false, port, true);
    execute_sql(
        root,
        false,
        port,
        "ALTER USER 'green'@'127.0.%' IDENTIFIED VIA mysql_native_password USING PASSWORD('inactive') OR unix_socket;",
    );
    f.run(ROTATE)
        .expect_refusal("two authentication methods")
        .says("mysql_native_password");
    assert!(!f.repo.join(super::RECORD).exists());
    configure_server(root, false, port);
    Api::new(true).execute(&f, ROTATE, Some(3), false, true);
    let pending = token(&f, PENDING);
    execute_sql(
        root,
        false,
        port,
        "ALTER USER 'green'@'127.0.%' IDENTIFIED VIA unix_socket;",
    );
    f.run(ROTATE)
        .expect_refusal("plugin changed after preparation");
    assert!(token(&f, GET).eq("originalCanary58") && token(&f, PENDING) == pending);
    configure_server(root, false, port);
    f.run(ROTATE).expect_success("retry after restoring plugin");
    assert!(token(&f, GET).eq(&pending));
}

fn visible_statement(root: &Path, pg: bool, port: u16, rotation: &mut Child) -> Vec<u8> {
    let mut probe = admin(root, pg, port);
    probe.stdout(Stdio::piped());
    if pg {
        probe.args(["-qAtc", "SELECT query FROM pg_stat_activity WHERE usename='carol' AND wait_event_type='Lock' AND state='active';"]);
    } else {
        probe.args(["-NBe", "SELECT INFO FROM information_schema.PROCESSLIST WHERE USER='carol' AND STATE LIKE 'Waiting%' AND INFO IS NOT NULL;"]);
    }
    let clock = Instant::now();
    loop {
        assert!(
            rotation.try_wait().unwrap().is_none(),
            "rotation stopped before the blocked update"
        );
        let result = probe.output().unwrap();
        assert!(result.status.success());
        if !result.stdout.is_empty() {
            return result.stdout;
        }
        assert!(
            clock.elapsed() < Duration::from_secs(10),
            "never observed a password update"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

#[cfg(target_os = "linux")]
fn check_processes(pid: u32, canaries: &[&str], client: &str) -> bool {
    let path = format!("/proc/{pid}");
    let name = std::fs::read_to_string(format!("{path}/comm")).unwrap();
    let mut found = name.trim() == client;
    let bytes = std::fs::read(format!("{path}/cmdline")).unwrap();
    for secret in canaries {
        assert!(
            !bytes.windows(secret.len()).any(|s| s == secret.as_bytes()),
            "password in arguments"
        );
    }
    let children = std::fs::read_to_string(format!("{path}/task/{pid}/children")).unwrap();
    for child in children.split_whitespace() {
        found |= check_processes(child.parse().unwrap(), canaries, client);
    }
    found
}

fn locked_role(root: &Path, pg: bool, port: u16) {
    use std::io::{BufRead, BufReader};
    configure_server(root, pg, port);
    let f = database_project(pg, port, true);
    let mut locker = admin(root, pg, port)
        .args(if pg {
            &["-qAt"][..]
        } else {
            &["-NB", "--unbuffered"][..]
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = locker.stdin.take().unwrap();
    if pg {
        writeln!(input,"SET idle_in_transaction_session_timeout=15000; BEGIN; UPDATE pg_authid SET rolname=rolname WHERE rolname='green'; SELECT 1;").unwrap();
    } else {
        writeln!(
            input,
            "SET wait_timeout=15; FLUSH TABLES WITH READ LOCK; SELECT 1;"
        )
        .unwrap();
    }
    let mut output = BufReader::new(locker.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "1");
    #[cfg(target_os = "linux")]
    let mut command = observed_rotation(&f);
    #[cfg(not(target_os = "linux"))]
    let mut command = f.command(ROTATE);
    let mut rotation = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let statement = visible_statement(root, pg, port, &mut rotation);
    let update = if pg { "ALTER " } else { "SET PASSWORD" };
    assert!(
        String::from_utf8_lossy(&statement).contains(update),
        "unexpected blocked statement"
    );
    let pending = token(&f, PENDING);
    let canaries = [pending.as_str(), "originalCanary58", "controlCanary47"];
    #[cfg(target_os = "linux")]
    assert!(
        check_processes(
            rotation.id(),
            &canaries,
            if pg { "psql" } else { "mariadb" }
        ),
        "did not inspect a blocked client"
    );
    let result = rotation.wait_with_output().unwrap();
    for bytes in [&statement, &result.stdout, &result.stderr] {
        for value in canaries {
            assert!(
                !bytes.windows(value.len()).any(|s| s == value.as_bytes()),
                "password in process list or diagnostics"
            );
        }
    }
    drop(input);
    assert!(locker.wait().unwrap().success());
    assert!(
        !result.status.success() && String::from_utf8_lossy(&result.stderr).contains("timeout")
    );
    assert!(token(&f, GET).eq("originalCanary58"));
    f.run(ROTATE).expect_success("retry unlocked");
    assert!(token(&f, GET).eq(&pending));
    f.run(RETIRE).expect_success("retire");
}

fn exercise(pg: bool) {
    let tmp = super::Fixture::new();
    let root = tmp.work.canonicalize().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let _server = start(&root, pg, port);
    if pg {
        let path = std::env::var_os("SAFIX_TEST_ROTATION_GUIDE").unwrap_or_else(|| {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../modules/flake/checks/declaration-file/fixtures/guide-rotating-secrets/safix.toml"
            )
            .into()
        });
        let guide = std::fs::read_to_string(path).unwrap();
        let mut api = Api::new(false);
        let declaration = guide.split_once("type = ").unwrap().1;
        let config = format!("type = {declaration}")
            .replace(".DB_PASSWORD.", ".TOKEN.")
            .replace(
                "host='127.0.0.1'",
                &format!("host='127.0.0.1', port={port}"),
            );
        seed(&root, pg, port);
        let f = project(&config, "initial", "");
        api.run(&f, ROTATE, None);
        let first = token(&f, GET);
        api.run(&f, ROTATE, None);
        assert!(first != "initial" && token(&f, GET) != first);
    }
    for overlap in [false, true] {
        seed(&root, pg, port);
        let mut api = Api::new(overlap);
        let f = project(&declaration(&api, pg, port), "blue:initial", "");
        for step in 1..=3 {
            let before = token(&f, GET);
            api.run(&f, ROTATE, Some(step));
            let pending = token(&f, PENDING);
            api.run(&f, TIMER, None);
            assert!(token(&f, GET) == pending && before != pending);
            assert_eq!(
                before.starts_with("blue:") != pending.starts_with("blue:"),
                overlap
            );
            if overlap {
                assert!(token(&f, PREVIOUS).eq(&before));
                api.run(&f, RETIRE, Some(step));
                api.run(&f, if step == 1 { RETIRE } else { TIMER }, None);
                f.run(PREVIOUS).expect_refusal("old login revoked");
            }
        }
    }
    for pair in [false, true] {
        builtin(&root, pg, port, pair);
        interrupted(&root, pg, port, pair);
    }
    if pg {
        refuse_trust(&root, port);
    } else {
        refuse_plugin(&root, port);
    }
    locked_role(&root, pg, port);
}

#[test]
#[ignore = "needs PostgreSQL server and client tools and python3 with psycopg2"]
fn postgres() {
    exercise(true);
}

#[test]
#[ignore = "needs MariaDB server and client tools and python3 with pymysql"]
fn mariadb() {
    exercise(false);
}
