#!/usr/bin/env bash
# Single quotes keep `$` literal on purpose: the child shell expands it.
# shellcheck disable=SC2016
# The command sequences README.md, docs/tutorials/first-secret-without-nix.md
# and docs/guides/onboarding-an-existing-project.md show, in the order they
# show them. Each region marked `# --8<-- [start:<name>]` is a block one of
# those documents quotes; the lines between regions set up the scratch projects
# and check what the commands did.
#
# Run it in an empty directory, with `safix`, `sops`, `age` and `git` on PATH
# and a git identity configured. It makes a second project, `shop`, beside that
# directory. It answers no prompt itself: `init` and `import --delete-source`
# ask for a yes, and `set` asks for the value twice.
set -euo pipefail

git init -q
printf '.env\n' >.gitignore
printf 'DATABASE_URL=postgres://app:s3cret@localhost/app\nAPI_TOKEN=tok_3f9a1c\n' >.env
git add .gitignore
git commit -qm 'ignore .env'

# --8<-- [start:start]
cat .gitignore
cat .env
# --8<-- [end:start]

# --8<-- [start:quickstart]
# --8<-- [start:init]
safix init --from .env --user alice
# --8<-- [end:init]
# --8<-- [start:import]
safix import .env --delete-source
# --8<-- [end:import]
# --8<-- [start:run]
safix run --all -- printenv DATABASE_URL API_TOKEN
# --8<-- [end:run]
# --8<-- [end:quickstart]

test ! -e .env

# --8<-- [start:written]
cat safix.toml
git log --stat --oneline -3
safix list
# --8<-- [end:written]

# --8<-- [start:only]
safix run --only api_token -- sh -c 'echo "${DATABASE_URL:-unset} ${API_TOKEN:+set}"'
# --8<-- [end:only]

printf 'SESSION_SECRET = { description = "signs session cookies" }\n' >>safix.toml

# --8<-- [start:declare]
tail -1 safix.toml
git commit -qam 'declare SESSION_SECRET'
# --8<-- [end:declare]

# `check` exits non-zero while a required entry holds no value.
set +e
# --8<-- [start:check]
safix check
# --8<-- [end:check]
status=$?
set -e
test "$status" -ne 0

# --8<-- [start:set]
safix set session_secret
git log --stat --oneline -1
# --8<-- [end:set]

safix check

# --8<-- [start:log]
safix log
# --8<-- [end:log]

# A coding-agent session is refused until it gives a reason.
set +e
# --8<-- [start:agent-refused]
CLAUDECODE=1 safix run --all -- printenv SESSION_SECRET
# --8<-- [end:agent-refused]
status=$?
set -e
test "$status" -ne 0

# --8<-- [start:agent-reason]
CLAUDECODE=1 safix run --all --reason 'reproduce the login bug' -- printenv SESSION_SECRET
safix log -n 2
# --8<-- [end:agent-reason]

# The onboarding guide's project, beside this one. Its files under shop/ are
# what the guide quotes; this checks the command produces them.
samples="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/shop"
mkdir ../shop
cd ../shop
git init -q
printf '.env\n' >.gitignore
printf 'DB_PASSWORD=hunter2\nSTRIPE_KEY=sk_test_4f2a\nNodeEnv=production\n' >.env
git add .gitignore
git commit -qm 'ignore .env'

safix init --from .env --user alice --yes
# Every line but the recipient, which is this run's own.
diff <(grep -v '^recipient = ' safix.toml) <(grep -v '^recipient = ' "$samples/safix.toml")

# --8<-- [start:shop-import]
safix import .env --delete-source --yes
# --8<-- [end:shop-import]

test ! -e .env
test "$(safix run --only nodeenv -- printenv NodeEnv)" = production

# A single-quoted dotenv value holds every byte literally.
safix import "$samples/quoted.env" --declare --yes
test "$(safix run --only database_url -- printenv DATABASE_URL)" = 'postgres://user:pa$$word@db/app'
