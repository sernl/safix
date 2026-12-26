#!/usr/bin/env bash
# The commands docs/guides/migrating-from-sops-nix-and-agenix.md walks, in the
# order it shows them. Each region marked `# --8<-- [start:<name>]` is a block
# the guide quotes; the lines between regions put the rules file the guide
# shows in place and check what the commands did.
#
# Run it in an empty directory, with `safix`, `age`, `ssh-keygen`, `git`, `jq`
# and `nix-instantiate` on PATH and a git identity configured.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --8<-- [start:keys]
mkdir keys legacy repo migration
ssh-keygen -q -t ed25519 -N '' -f keys/user1
ssh-keygen -q -t ed25519 -N '' -f keys/user2
user1=$(cut -d' ' -f1,2 keys/user1.pub) user2=$(cut -d' ' -f1,2 keys/user2.pub)
# --8<-- [end:keys]

cp "$here/secrets.nix" legacy/secrets.nix
chmod u+w legacy/secrets.nix

# --8<-- [start:legacy]
sed -i -e "s|@user1@|$user1|" -e "s|@user2@|$user2|" legacy/secrets.nix
printf one | age -r "$user1" -r "$user2" -o legacy/secret1.age
printf two | age -r "$user1" -o legacy/secret2.age
printf three | age -r "$user1" -r "$user2" -o legacy/-leading-hyphen-filename.age
printf four | age -a -r "$user1" -o legacy/armored-secret.age
# --8<-- [end:legacy]

sha256sum legacy/* >legacy.sha256

# --8<-- [start:subjects]
printf '[users.user1]\nkeys = ["%s"]\n\n[users.user2]\nkeys = ["%s"]\n' "$user1" "$user2" >keys/subjects.toml
# --8<-- [end:subjects]

if safix migrate plan --from agenix --rules legacy/secrets.nix --subjects keys/subjects.toml --source-identity keys/user1 --out migration 2>refused.txt; then
  echo "a file name safix does not declare was accepted" >&2
  exit 1
fi
grep -q 'is not a name safix declares; pass --rename' refused.txt
test -z "$(ls migration)"

# --8<-- [start:plan]
safix migrate plan --from agenix --rules legacy/secrets.nix --subjects keys/subjects.toml --source-identity keys/user1 --out migration --rename -leading-hyphen-filename.age=leading-hyphen
# --8<-- [end:plan]

test -f migration/plan.json
test -f migration/declarations.nix
test -f migration/declarations.toml

# --8<-- [start:declare]
cd repo && git init -q
cp ../migration/declarations.toml safix.toml
git add safix.toml && git commit -qm 'declare the migrated secrets'
safix fix --yes && git add -A && git commit -qm 'safix policy'
# --8<-- [end:declare]

# --8<-- [start:migrate]
safix migrate ../migration/plan.json
# --8<-- [end:migrate]

test "$(git log -1 --format=%s)" = "chore(safix): migrate 4 entries from plan.json"
test -z "$(git status --porcelain --untracked-files=all)"
safix check
file_of() {
  jq -r --arg name "$1" '.entries[] | select(.name == $name) | .destination.file' ../migration/receipt.json
}
test "$(age -d -i ../keys/user2 "$(file_of secret1)")" = one
if age -d -i ../keys/user2 "$(file_of secret2)" >/dev/null 2>&1; then
  echo "user2 opened secret2, which only user1 holds" >&2
  exit 1
fi
test "$(age -d -i ../keys/user1 "$(file_of armored-secret)")" = four
cd ..
sha256sum --check --quiet legacy.sha256
