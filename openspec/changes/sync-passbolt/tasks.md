# Tasks

## 1. The target

- [x] 1.1 Read the source of `go-passbolt-cli` 0.5.2 for its flags, its JSON, its login and the wording of each failure, and run the packaged client for the ones that need no server.
- [x] 1.2 Write the adapter: the first read as the login check, standard input closed, an unreachable server told apart from a login that failed, and every write refused.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- passbolt`.
  Done: 2 passed; 0 failed.
- [x] 1.3 Drive the pull, the absent and empty resources, each login failure and the refused modes through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test passbolt_cli`.
  Done: 3 passed; 0 failed.
- [x] 1.4 Pull through the packaged client from a server the test answers for.
  Verify `cargo test -j 3 -p safix --locked --test passbolt_client` with `SAFIX_TEST_PASSBOLT` set.
  Done: 1 passed; 0 failed.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.passbolt.mappings`, reserve the word, and refuse every mode but `passbolt-to-safix` and an id that is not a UUID at evaluation.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/passbolt.md`, the CLI reference section, the refusal rows and the environment variables, with what was not observed.
- [x] 3.2 Build the check `safix-passbolt-client`.
  Done: built.
- [x] 3.3 Verify `openspec validate sync-passbolt --strict`.
  Done: valid.
