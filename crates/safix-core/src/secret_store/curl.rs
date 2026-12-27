//! Requests to a service's HTTP API, made through `curl`.
//!
//! # What travels where
//!
//! `curl --disable --config -` is every request's argument vector: the URL, the
//! headers and the body are in the configuration curl reads from standard
//! input, a value as a JSON string inside `data-raw`, which curl sends as
//! given. `--disable` keeps a `curlrc` from adding an option such as
//! `insecure` or `trace`. The token is curl's to read: `variable = "%NAME"`
//! imports it from the environment curl inherits, and `expand-header` places
//! it, so safix never looks at it. Both options arrived in curl 8.3.0
//! (<https://curl.se/docs/manpage.html#--variable>), and an older curl is
//! refused. The quoting is `src/tool_parsecfg.c`'s `unslashquote` at 8.22.0,
//! and the tests below hold it to a real curl.

use std::path::PathBuf;

use zeroize::Zeroizing;

use super::process;
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::StoreTarget;

/// The environment variable naming the `curl` to run.
pub const CURL_OVERRIDE: &str = "SAFIX_CURL";

/// The first curl with `--variable` and `--expand-<option>`.
const NEEDED: (u32, u32) = (8, 3);

/// The one argument vector a request is made with.
const REQUEST: [&str; 3] = ["--disable", "--config", "-"];

/// One answer, whose body may hold a value.
pub(super) struct Reply {
    pub(super) status: String,
    /// The `ETag` header as it was sent, empty where there was none.
    #[allow(dead_code)]
    pub(super) etag: String,
    /// The `X-Next-Page` header, empty where there was none.
    #[allow(dead_code)]
    pub(super) next_page: String,
    pub(super) body: Zeroizing<Vec<u8>>,
}

/// Why a request got no answer a service can read.
pub(super) enum Failure {
    /// No token, or one that was not accepted, in the words that said so.
    Token(String),
    /// Curl's own refusal.
    Curl(String),
    /// The program could not be run or written to.
    Run(Error),
}

impl Failure {
    /// The failure an answer is where its status refuses the token.
    pub(super) fn refused(reply: &Reply) -> Self {
        Self::Token(format!("the service answered with status {}", reply.status))
    }

    /// This failure as a refusal over one address, with the command that gives
    /// the operator a token.
    pub(super) fn over(
        self,
        target: StoreTarget,
        address: &str,
        login: impl FnOnce() -> String,
    ) -> Error {
        match self {
            Self::Token(output) => Error::SecretStoreSignedOut {
                target: target.word(),
                remedy: login(),
                output,
            },
            Self::Curl(output) => failed(target, address, output),
            Self::Run(error) => error,
        }
    }
}

/// The client's refusal, or the service's, over one address.
pub(super) fn failed(target: StoreTarget, address: &str, output: String) -> Error {
    Error::SecretStoreCommandFailed {
        target: target.word(),
        address: address.to_owned(),
        arguments: REQUEST.join(" "),
        output,
    }
}

/// One piece of a JSON request body.
pub(super) enum Piece<'a> {
    /// JSON as it is sent.
    Text(&'a str),
    /// A value, sent as a JSON string.
    Value(&'a Secret),
}

/// The configuration lines of request headers, each a whole `Name: value`.
pub(super) fn headers(headers: &[&str]) -> Zeroizing<Vec<u8>> {
    let mut lines = Zeroizing::new(Vec::new());
    for header in headers {
        parameter(&mut lines, "header", header.as_bytes());
    }
    lines
}

/// The configuration lines of a request with a JSON body, whose content type
/// is plain JSON unless `extra` names another.
///
/// # Errors
///
/// [`Error::SecretRead`] for a value that is not text.
pub(super) fn sending(
    method: &str,
    extra: &[&str],
    body: &[Piece<'_>],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut document = Zeroizing::new(Vec::with_capacity(
        body.iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.len(),
                // JSON spells one byte as at most six, so nothing is
                // reallocated and no copy of the value is left behind.
                Piece::Value(value) => value.len().saturating_mul(6).saturating_add(2),
            })
            .fold(0, usize::saturating_add),
    ));
    for piece in body {
        match piece {
            Piece::Text(text) => document.extend_from_slice(text.as_bytes()),
            Piece::Value(value) => value
                .write_json_to(&mut *document)
                .map_err(|cause| Error::SecretRead { cause })?,
        }
    }
    let head = headers(extra);
    let mut lines = Zeroizing::new(Vec::with_capacity(
        document
            .len()
            .saturating_mul(2)
            .saturating_add(head.len())
            .saturating_add(256),
    ));
    parameter(&mut lines, "request", method.as_bytes());
    if !extra
        .iter()
        .any(|header| header.starts_with("Content-Type:"))
    {
        parameter(&mut lines, "header", b"Content-Type: application/json");
    }
    lines.extend_from_slice(&head);
    parameter(&mut lines, "data-raw", &document);
    Ok(lines)
}

/// One option line. A quote and a backslash are all that curl's quoting has to
/// protect, because no caller hands over a line break: JSON leaves no control
/// character bare, and a header is checked before it is sent.
fn parameter(lines: &mut Vec<u8>, option: &str, parameter: &[u8]) {
    lines.extend_from_slice(option.as_bytes());
    lines.extend_from_slice(b" = \"");
    for byte in parameter {
        if matches!(byte, b'"' | b'\\') {
            lines.push(b'\\');
        }
        lines.push(*byte);
    }
    lines.extend_from_slice(b"\"\n");
}

/// `text` with every byte but the unreserved ones percent-encoded, for one
/// segment of a path or one value of a query.
pub(super) fn encoded(text: &str) -> String {
    use std::fmt::Write as _;
    let mut spelled = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            spelled.push(char::from(byte));
        } else {
            let _ = write!(spelled, "%{byte:02X}");
        }
    }
    spelled
}

/// Refuse a value a service that keeps environment variables as text could not
/// hand to a program whole.
///
/// # Errors
///
/// [`Error::EmptyValue`], [`Error::SecretStoreValueNotText`] and
/// [`Error::SecretStoreValueAltered`] for a NUL byte.
pub(super) fn variable(target: StoreTarget, address: &str, value: &Secret) -> Result<()> {
    if value.is_empty() {
        return Err(Error::EmptyValue);
    }
    if !value.is_utf8() {
        return Err(Error::SecretStoreValueNotText {
            target: target.word(),
            address: address.to_owned(),
        });
    }
    if value.contains_nul() {
        return Err(Error::SecretStoreValueAltered {
            target: target.word(),
            address: address.to_owned(),
            channel: "the environment variable a program reads it from",
            bytes: "a NUL byte",
        });
    }
    Ok(())
}

/// One service's API, as curl reaches it.
pub(super) struct Curl {
    target: StoreTarget,
    program: PathBuf,
    /// The one origin the token is sent to, with any path the API is under.
    base: String,
    /// The environment variable curl reads the operator's token from.
    token: &'static str,
}

impl Curl {
    /// Curl for one service, once its version is known to serve.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreUnavailable`] where it cannot be run and
    /// [`Error::SecretStoreClientTooOld`] where it is too old.
    pub(super) fn open(target: StoreTarget, base: String, token: &'static str) -> Result<Self> {
        let curl = Self {
            target,
            program: super::program(CURL_OVERRIDE, "curl"),
            base,
            token,
        };
        curl.check_version()?;
        Ok(curl)
    }

    pub(super) fn base(&self) -> &str {
        &self.base
    }

    fn run(&self, arguments: &[&str], body: Option<&[u8]>) -> Result<process::Answer> {
        let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
        process::run(
            self.target.word(),
            CURL_OVERRIDE,
            &self.program,
            &arguments,
            &[],
            body,
        )
    }

    fn check_version(&self) -> Result<()> {
        let answer = self.run(&["--disable", "--version"], None)?;
        let said = String::from_utf8_lossy(&answer.stdout);
        let found = said.lines().next().unwrap_or_default();
        if version(found).is_some_and(|version| version >= NEEDED) {
            return Ok(());
        }
        Err(Error::SecretStoreClientTooOld {
            target: self.target.word(),
            program: self.program.display().to_string(),
            variable: CURL_OVERRIDE,
            found: found.to_owned(),
            needed: "8.3.0",
            reason: "it is the first that reads the token from the environment by itself \
                     (--variable), so that the token is in no argument vector and safix never \
                     reads it",
        })
    }

    /// Make one request, with the lines every request has and `lines` added.
    pub(super) fn request(&self, path: &str, lines: &[u8]) -> std::result::Result<Reply, Failure> {
        let mut config = Zeroizing::new(Vec::with_capacity(lines.len().saturating_add(1024)));
        config.extend_from_slice(
            format!(
                "silent\n\
                 show-error\n\
                 max-time = 60\n\
                 variable = \"%{token}\"\n\
                 expand-header = \"Authorization: Bearer {{{{{token}:trim}}}}\"\n\
                 url = \"{base}{path}\"\n\
                 write-out = \"\\n%header{{etag}}\\n%header{{x-next-page}}\\n%{{http_code}}\"\n",
                token = self.token,
                base = self.base,
            )
            .as_bytes(),
        );
        config.extend_from_slice(lines);
        let answer = self.run(&REQUEST, Some(&config)).map_err(Failure::Run)?;
        if !answer.success {
            return Err(if answer.stderr.contains("import fail, not set") {
                Failure::Token(answer.stderr)
            } else {
                Failure::Curl(answer.stderr)
            });
        }
        // The four parts `write-out` leaves: the body, then one line each.
        let mut parts = answer.stdout.rsplitn(4, |byte| *byte == b'\n');
        let mut line = || {
            parts
                .next()
                .map(|line| String::from_utf8_lossy(line).trim().to_owned())
        };
        let (Some(status), Some(next_page), Some(etag)) = (line(), line(), line()) else {
            return Err(Failure::Curl(String::from(
                "curl did not print the status of the answer",
            )));
        };
        Ok(Reply {
            status,
            etag,
            next_page,
            body: Zeroizing::new(parts.next().unwrap_or_default().to_vec()),
        })
    }
}

/// The major and minor number in `curl --version`'s first line.
fn version(line: &str) -> Option<(u32, u32)> {
    let mut numbers = line.strip_prefix("curl ")?.split('.');
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    #[test]
    fn the_version_is_read_from_curls_first_line_and_compared_by_number() {
        assert!(version("curl 8.22.0 (x86_64-pc-linux-gnu) libcurl/8.22.0") >= Some(NEEDED));
        assert!(version("curl 10.0.0 (x86_64)") >= Some(NEEDED));
        assert!(version("curl 8.2.1 (x86_64)") < Some(NEEDED));
        assert_eq!(version("something else"), None);
    }

    /// One request as a server received it.
    pub(in crate::secret_store) struct Served {
        pub(in crate::secret_store) request: String,
        pub(in crate::secret_store) authorization: String,
        /// Every other header, its name in lowercase.
        pub(in crate::secret_store) headers: Vec<(String, String)>,
        pub(in crate::secret_store) body: Vec<u8>,
    }

    /// A server on loopback that answers one request with `status`, the header
    /// lines `extra`, each ended by CRLF, and `answer`.
    pub(in crate::secret_store) fn answered(
        status: &'static str,
        extra: &'static str,
        answer: &'static str,
    ) -> (String, std::thread::JoinHandle<Served>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let (mut authorization, mut length) = (String::new(), 0);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                let (name, held) = line.split_once(": ").unwrap();
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => held.clone_into(&mut authorization),
                    "content-length" => length = held.parse().unwrap(),
                    other => headers.push((other.to_owned(), held.to_owned())),
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            write!(
                reader.get_mut(),
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            Served {
                request: request.trim_end().to_owned(),
                authorization,
                headers,
                body,
            }
        });
        (base, served)
    }

    /// Whether the real curl is here and new enough, and this process holds no
    /// variable of the operator's for it to inherit; a run that requires curl
    /// fails without it. Asked before a test opens a socket.
    ///
    /// A test cannot clean its own environment, so outside a clean one this runs
    /// `test` of the module `within` again with `PATH` alone and holds that run
    /// to having passed.
    pub(in crate::secret_store) fn ready(within: &str, test: &str) -> bool {
        let present = std::process::Command::new("curl")
            .args(["--disable", "--version"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .output()
            .is_ok_and(|ran| {
                let said = String::from_utf8_lossy(&ran.stdout).into_owned();
                version(said.lines().next().unwrap_or_default()) >= Some(NEEDED)
            });
        assert!(
            present || std::env::var_os("SAFIX_TEST_REQUIRE_CURL").is_none(),
            "this run requires curl 8.3.0 or later on the path"
        );
        if !present {
            eprintln!("curl: no curl 8.3.0 or later; nothing was asserted");
            return false;
        }
        if std::env::var_os("SAFIX_TEST_CLEAN").is_some() {
            return true;
        }
        let name = format!("{}::{test}", within.split_once("::").unwrap().1);
        let ran = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("SAFIX_TEST_CLEAN", "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        false
    }

    /// The real curl over a server of a test's own.
    ///
    /// `PATH` stands in for the token variable: it is set in every process, and
    /// what is asserted is that curl, not safix, read it.
    pub(in crate::secret_store) fn real_curl(target: StoreTarget, base: String) -> Curl {
        Curl {
            target,
            program: PathBuf::from("curl"),
            base,
            token: "PATH",
        }
    }

    #[test]
    fn a_real_curl_sends_a_quoted_header_and_gives_back_the_answers_own() {
        if !ready(
            module_path!(),
            "a_real_curl_sends_a_quoted_header_and_gives_back_the_answers_own",
        ) {
            return;
        }
        let (base, served) = answered(
            "200 OK",
            "ETag: W/\"after\"\r\nX-Next-Page: 3\r\n",
            "{\"A\":\n1}\n",
        );
        let path = format!("/v/{}?filter%5Bscope%5D={}", encoded("a/b"), encoded("r/*"));
        let lines = sending("PATCH", &["If-Match: \"a\\b\""], &[Piece::Text("{}")]).unwrap();
        let reply = real_curl(StoreTarget::Fly, base)
            .request(&path, &lines)
            .ok()
            .unwrap();

        assert_eq!(reply.status, "200");
        assert_eq!(reply.etag, "W/\"after\"");
        assert_eq!(reply.next_page, "3");
        assert_eq!(reply.body.as_slice(), b"{\"A\":\n1}\n");
        let served = served.join().unwrap();
        assert_eq!(
            served.request,
            "PATCH /v/a%2Fb?filter%5Bscope%5D=r%2F%2A HTTP/1.1"
        );
        assert!(
            served
                .headers
                .contains(&("if-match".to_owned(), "\"a\\b\"".to_owned()))
        );
        assert_eq!(served.body, b"{}");
    }

    #[test]
    fn an_answer_without_the_headers_leaves_them_empty() {
        if !ready(
            module_path!(),
            "an_answer_without_the_headers_leaves_them_empty",
        ) {
            return;
        }
        let (base, served) = answered("404 Not Found", "", "");
        let reply = real_curl(StoreTarget::Fly, base)
            .request("/x", b"")
            .ok()
            .unwrap();
        assert_eq!((reply.status.as_str(), reply.etag.as_str()), ("404", ""));
        assert!(reply.next_page.is_empty() && reply.body.is_empty());
        served.join().unwrap();
    }
}
