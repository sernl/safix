## 1. Declaration and expansion

- [x] 1.1 Declare `flake.safix.mirrors` with `users`, `group`, `names` and one leg per store target.
- [x] 1.2 Expand each mirror into typed mappings at the projection, substituting `{user}` and `{name}`.
- [x] 1.3 Refuse an undeclared user, group or scope, a mirror covering nobody, a mirror naming no target, a collision with a hand-written id, and an expansion a target's rules refuse.
- [x] 1.4 Narrow a mirror to the entries delivery scopes list, in both declaration forms.

## 2. Verification

- [x] 2.1 `checks.safix-mirrors` holds the expanded ids, addresses, typed defaults, globs and every refusal.
- [x] 2.2 The declaration file's agreement fixtures hold a mirror's expansion and its refusals to the Rust resolver.

## 3. Documentation

- [x] 3.1 A "Mirrors" section in the declarations reference and a "Many entries at once" section in the password-manager guide.
