//! [`crate::digest`] against the pinned coreutils `sha256sum`.
//!
//! The function has no branch on content, only on length, so this target has
//! no libFuzzer binary and no corpus: every length across four padding
//! boundaries and a seeded random set are compared in one invocation of the
//! tool on every check.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;

    use proptest::strategy::{Strategy as _, ValueTree as _};
    use proptest::test_runner::TestRunner;

    use crate::digest::sha256_hex;
    use crate::fuzzing::{bytes, config};

    /// A scratch directory of its own, removed when dropped.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn every_digest_agrees_with_coreutils() {
        let mut inputs: Vec<Vec<u8>> = (0..=300_u16)
            .map(|length| {
                (0..length)
                    .map(|at| {
                        u8::try_from(at.checked_rem(251).unwrap_or_default()).unwrap_or_default()
                    })
                    .collect()
            })
            .collect();
        let mut runner = TestRunner::new(config("sha256"));
        for _ in 0..runner.config().cases {
            inputs.push(
                bytes()
                    .new_tree(&mut runner)
                    .expect("a value is generated")
                    .current(),
            );
        }

        let scratch =
            Scratch(std::env::temp_dir().join(format!("safix-fuzz-sha256-{}", std::process::id())));
        std::fs::create_dir_all(&scratch.0).expect("the scratch directory is made");
        let mut expected = BTreeMap::new();
        let mut command = Command::new("sha256sum");
        for (at, input) in inputs.iter().enumerate() {
            let path = scratch.0.join(at.to_string());
            std::fs::write(&path, input).expect("an input is written");
            expected.insert(path.display().to_string(), sha256_hex(input));
            command.arg(&path);
        }
        let output = command.output().expect("coreutils sha256sum is on PATH");
        assert!(output.status.success(), "sha256sum failed");

        let printed = String::from_utf8(output.stdout).expect("sha256sum writes text");
        let mut compared = 0_usize;
        for line in printed.lines() {
            let (digest, path) = line.split_once("  ").expect("a sha256sum line");
            assert_eq!(
                expected.get(path).map(String::as_str),
                Some(digest),
                "{path}"
            );
            compared = compared.saturating_add(1);
        }
        assert_eq!(compared, inputs.len());
    }
}
