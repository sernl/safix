# Tasks

## 1. One place for both streams

- [x] 1.1 Route every write to standard output and standard error through `output`, ending the run with the sweep on a failed write; verify `clippy::print_stdout` and `clippy::print_stderr` deny any write that bypasses it.
- [x] 1.2 Add `closed_stream` tests for `list`, `list --json` and `import --delete-source --yes` on a pipe closed before the run; verify each exits 141 with no panic and leaves the repository and the source as they were.
