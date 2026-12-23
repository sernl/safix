# Tasks

## 1. The enumeration

- [x] 1.1 Drop a `<not set>` line and any line whose id half is not a whitespace-free `<generator>/<file>` from the clan listing the audit reads.
  Verify `cargo test -p safix-core --locked --lib clan` and `cargo test -p safix --locked --test audit -- a_declared_var_without_a_value_is_not_lingering`.
