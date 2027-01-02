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
            .arg(root);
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
                "--skip-log-bin",
            ])
            .arg(format!("--port={port}"))
            .arg(format!("--datadir={}/db", root.display()))
            .arg(format!("--socket={}/db.sock", root.display()))
            .arg(format!("--pid-file={}/db.pid", root.display()));
        (init, server)
    };
    assert!(init.status().unwrap().success());
    let mut child = Server(server.stderr(Stdio::null()).spawn().unwrap());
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
    if pg: cursor.execute('ALTER ROLE '+name+' PASSWORD %s',(password,))
    else: cursor.execute("ALTER USER '"+name+"'@'127.0.0.1' IDENTIFIED BY %s",(password,))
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
runtime_inputs = ["python3", "curl"]
verify = '''{}'''
change = '''{}'''
{retire}
"#,
        hook("verify"),
        hook("change")
    )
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
