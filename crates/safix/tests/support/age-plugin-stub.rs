//! An age plugin with no device behind it, for the plugin kinds no check can
//! hold the hardware of.
//!
//! The suite puts this binary on `PATH` as `age-plugin-<name>` and declares
//! `<name>` in `flake.safix.agePlugins`. age and sops find it there by name,
//! exactly as they find age-plugin-fido2-hmac, and speak the C2SP age plugin
//! protocol to it (`--age-plugin=recipient-v1` and `--age-plugin=identity-v1`,
//! <https://c2sp.org/age-plugin>). `--generate` prints what
//! age-plugin-fido2-hmac 0.5.0 prints (`main.go`, the `generate` path): a
//! `# created:` line, a `# public key:` line naming the plugin recipient, and
//! either the identity line or, with `SAFIX_PLUGIN_STUB_NO_IDENTITY` set, the
//! line that says the key decrypts with `age -d -j <name>` and no identity file.
//!
//! # What the stub is, and what it is not
//!
//! It is the protocol, held to it by the clients that speak it: a stanza it
//! writes that real age or real sops could not parse, a recipient whose bech32
//! checksum they refused, or a phase it ended out of turn fails the tests that
//! drive it, because those tests encrypt with the real tools and decrypt with
//! them. That is how its fidelity to the interface is established, and it is
//! the only claim it makes.
//!
//! It is not a key. The recipient carries 32 random bytes, the stanza carries
//! the same bytes, and the file key is masked with them, so anyone holding a
//! file it wrapped can open it. A device is what a real plugin adds and what
//! no check here observes: a touch, a PIN, a credential that never leaves the
//! hardware.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::string_slice,
    // Bech32 and base64: shifts, sums and indices over values each encoding
    // bounds to a few bits.
    clippy::arithmetic_side_effects
)]

use std::io::{BufRead, Read, Write};

/// The bech32 alphabet.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The stanza type this plugin writes and opens.
const STANZA: &str = "fido2-hmac";

fn main() {
    let program = std::env::args().next().unwrap_or_default();
    let name = std::path::Path::new(&program)
        .file_name()
        .and_then(|file| file.to_str())
        .and_then(|file| file.strip_prefix("age-plugin-"))
        .unwrap_or_else(|| panic!("run as age-plugin-<name>, not {program}"))
        .to_owned();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(spool) = std::env::var_os("SAFIX_PLUGIN_STUB_SPOOL") {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(spool)
            .unwrap();
        writeln!(log, "{}", arguments.join(" ")).unwrap();
    }
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--version"] => println!("age-plugin-{name} v0.5.0"),
        ["--age-plugin=recipient-v1"] => recipient_phase(&name),
        ["--age-plugin=identity-v1"] => identity_phase(&name),
        ["-g" | "--generate"] => generate(&name),
        _ => {
            eprintln!("age-plugin-{name}: unknown arguments {arguments:?}");
            std::process::exit(2);
        }
    }
}

/// A new key, printed as age-plugin-fido2-hmac prints one.
fn generate(name: &str) {
    let mut key = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut key)
        .unwrap();
    let recipient = bech32_encode(&format!("age1{name}"), &key);
    println!("# created: 2026-12-01T00:00:00Z");
    println!("# public key: {recipient}");
    if std::env::var_os("SAFIX_PLUGIN_STUB_NO_IDENTITY").is_some() {
        println!("# for decryption, use `age -d -j {name}` without any identity file.");
    } else {
        let identity = bech32_encode(&format!("age-plugin-{name}-"), &key).to_ascii_uppercase();
        println!("{identity}");
    }
}

/// One stanza: its arguments and its body.
type Stanza = (Vec<String>, Vec<u8>);

/// The next stanza the client wrote, or nothing at the end of input.
fn read_stanza(input: &mut impl BufRead) -> Option<Stanza> {
    let mut header = String::new();
    if input.read_line(&mut header).ok()? == 0 {
        return None;
    }
    let header = header.trim_end_matches('\n');
    let arguments: Vec<String> = header
        .strip_prefix("-> ")
        .unwrap_or_else(|| panic!("not a stanza header: {header:?}"))
        .split(' ')
        .map(str::to_owned)
        .collect();
    let mut body = String::new();
    loop {
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        let line = line.trim_end_matches('\n');
        body.push_str(line);
        if line.len() < 64 {
            break;
        }
    }
    Some((arguments, base64_decode(&body)))
}

/// One stanza, as the protocol frames it.
fn write_stanza(output: &mut impl Write, arguments: &[&str], body: &[u8]) {
    writeln!(output, "-> {}", arguments.join(" ")).unwrap();
    let encoded = base64_encode(body);
    let mut rest = encoded.as_str();
    while rest.len() >= 64 {
        writeln!(output, "{}", &rest[..64]).unwrap();
        rest = &rest[64..];
    }
    writeln!(output, "{rest}").unwrap();
    output.flush().unwrap();
}

/// Send one command and read the client's answer to it.
fn command(input: &mut impl BufRead, output: &mut impl Write, arguments: &[&str], body: &[u8]) {
    write_stanza(output, arguments, body);
    let (answer, _) = read_stanza(input).expect("the client closed before answering");
    assert_eq!(answer[0], "ok", "the client answered {answer:?}");
}

/// The 32 bytes a recipient or identity of this plugin carries.
fn key_of(text: &str, hrp: &str) -> Option<Vec<u8>> {
    let (found, data) = bech32_decode(&text.to_ascii_lowercase())?;
    (found == hrp).then_some(data)
}

/// The mask over the file key.
fn masked(file_key: &[u8], key: &[u8]) -> Vec<u8> {
    file_key
        .iter()
        .zip(key.iter().cycle())
        .map(|(byte, mask)| byte ^ mask)
        .collect()
}

fn recipient_phase(name: &str) {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    let mut keys = Vec::new();
    let mut file_keys = Vec::new();
    while let Some((arguments, body)) = read_stanza(&mut input) {
        match arguments[0].as_str() {
            "add-recipient" => keys.push(
                key_of(&arguments[1], &format!("age1{name}"))
                    .unwrap_or_else(|| panic!("not a recipient of mine: {}", arguments[1])),
            ),
            "add-identity" => keys.push(
                key_of(&arguments[1], &format!("age-plugin-{name}-"))
                    .unwrap_or_else(|| panic!("not an identity of mine: {}", arguments[1])),
            ),
            "wrap-file-key" => file_keys.push(body),
            "done" => break,
            _ => {}
        }
    }
    for (index, file_key) in file_keys.iter().enumerate() {
        let index = index.to_string();
        for key in &keys {
            let id = base64_encode(key);
            command(
                &mut input,
                &mut output,
                &["recipient-stanza", &index, STANZA, &id],
                &masked(file_key, key),
            );
        }
    }
    write_stanza(&mut output, &["done"], &[]);
}

fn identity_phase(name: &str) {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    let mut identities = Vec::new();
    let mut stanzas: Vec<(String, Vec<String>, Vec<u8>)> = Vec::new();
    while let Some((arguments, body)) = read_stanza(&mut input) {
        match arguments[0].as_str() {
            "add-identity" => identities.push(
                key_of(&arguments[1], &format!("age-plugin-{name}-"))
                    .unwrap_or_else(|| panic!("not an identity of mine: {}", arguments[1])),
            ),
            "recipient-stanza" if arguments.get(2).map(String::as_str) == Some(STANZA) => {
                stanzas.push((arguments[1].clone(), arguments[3..].to_vec(), body));
            }
            "done" => break,
            _ => {}
        }
    }
    let mut answered = Vec::new();
    for (file, arguments, body) in &stanzas {
        if answered.contains(file) {
            continue;
        }
        let Some(key) = arguments.first().map(|id| base64_decode(id)) else {
            continue;
        };
        // An empty identity is the plugin's default one, `age -j <name>`: the
        // key is whatever the stanza names, as it is for a credential the
        // device finds by itself.
        if identities
            .iter()
            .any(|identity| identity.is_empty() || *identity == key)
        {
            command(
                &mut input,
                &mut output,
                &["file-key", file],
                &masked(body, &key),
            );
            answered.push(file.clone());
        }
    }
    write_stanza(&mut output, &["done"], &[]);
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0_u32, |word, (index, byte)| {
            word | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..=chunk.len() {
            text.push(char::from(
                ALPHABET[(word >> (18 - 6 * index) & 63) as usize],
            ));
        }
    }
    text
}

fn base64_decode(text: &str) -> Vec<u8> {
    let value = |letter: u8| -> u32 {
        match letter {
            b'A'..=b'Z' => u32::from(letter - b'A'),
            b'a'..=b'z' => u32::from(letter - b'a') + 26,
            b'0'..=b'9' => u32::from(letter - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not unpadded base64: {text:?}"),
        }
    };
    let mut bytes = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let word = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |word, (index, letter)| {
                word | value(*letter) << (18 - 6 * index)
            });
        for index in 0..chunk.len().saturating_sub(1) {
            bytes.push((word >> (16 - 8 * index) & 0xff) as u8);
        }
    }
    bytes
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    values.fold(1, |check, value| {
        let top = check >> 25;
        let mut next = (check & 0x01ff_ffff) << 5 ^ u32::from(value);
        for (bit, generator) in GENERATOR.iter().enumerate() {
            if top >> bit & 1 == 1 {
                next ^= generator;
            }
        }
        next
    })
}

fn expanded(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    bytes
        .iter()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(bytes.iter().map(|byte| byte & 31))
        .collect()
}

fn regroup(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut accumulator = 0_u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for value in data {
        accumulator = (accumulator << from | u32::from(*value)) & ((1 << (from + to - 1)) - 1);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push((accumulator >> bits & ((1 << to) - 1)) as u8);
        }
    }
    if pad && bits > 0 {
        out.push((accumulator << (to - bits) & ((1 << to) - 1)) as u8);
    } else if !pad && (bits >= from || accumulator << (to - bits) & ((1 << to) - 1) != 0) {
        return None;
    }
    Some(out)
}

fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let five = regroup(data, 8, 5, true).unwrap();
    let check = polymod(
        expanded(hrp)
            .into_iter()
            .chain(five.iter().copied())
            .chain([0; 6]),
    ) ^ 1;
    let mut text = format!("{hrp}1");
    for value in five
        .iter()
        .copied()
        .chain((0..6).map(|index| (check >> (5 * (5 - index)) & 31) as u8))
    {
        text.push(char::from(CHARSET[value as usize]));
    }
    text
}

fn bech32_decode(text: &str) -> Option<(String, Vec<u8>)> {
    let (hrp, rest) = text.rsplit_once('1')?;
    let values: Vec<u8> = rest
        .bytes()
        .map(|letter| CHARSET.iter().position(|c| *c == letter).map(|p| p as u8))
        .collect::<Option<_>>()?;
    if values.len() < 6 || polymod(expanded(hrp).into_iter().chain(values.iter().copied())) != 1 {
        return None;
    }
    let data = regroup(&values[..values.len() - 6], 5, 8, false)?;
    Some((hrp.to_owned(), data))
}
