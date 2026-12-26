//! An `ejson` that answers `decrypt` and nothing else.
//!
//! Its answers were measured with ejson 1.6.0 on 2026-12-25: `ejson decrypt
//! <file>` prints the whole document in the clear and exits 0; a key directory
//! without the file's private key exits 1 saying `couldn't read key file`; a
//! value still in the clear exits 1 saying `invalid message format`.
//! `ejson_cli.rs` drives the real tool, so this stand-in only has to answer what
//! was asked for and record how it was asked.
//!
//! The document it prints is the spool's `document`. The `nokey` switch makes it
//! refuse as ejson does without a private key.

mod spool;

fn main() {
    let arguments = spool::arguments();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (["decrypt", _] | ["--keydir", _, "decrypt", _]) = words.as_slice() else {
        spool::append("mutations", &arguments.join(" "));
        spool::fail(2, "safix ran an invocation it never runs");
    };
    if spool::switched("nokey") {
        spool::fail(
            1,
            "Decryption failed: couldn't read key file (open /opt/ejson/keys/0: no such file or directory)",
        );
    }
    print!(
        "{}",
        std::fs::read_to_string(spool::path("document")).unwrap_or_default()
    );
}
