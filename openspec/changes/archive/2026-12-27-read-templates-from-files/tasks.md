# Tasks

## 1. The options

- [x] 1.1 Declare `file` and `name`, refuse both or neither of `file` and `content`, and refuse two templates of one name.
  Verified by evaluating a NixOS configuration with a template reading `file` under a changed `name`: its content and path follow both.
- [x] 1.2 Document both options and the default difference from sops-nix.
- [x] 1.3 Verify `openspec validate read-templates-from-files --strict`.
