#!/usr/bin/env bash
# Builds, inside the runner, what the CI guide assumes already exists: the
# `shop` repository declared in `safix.toml` with the runner granted the server
# scope, and the runner's own age identity. Both are made here and thrown away
# with the job, so the workflow needs no repository secret.
#
# Usage: fixture.sh <directory>
#
# The runner's private key leaves this step only as the step output `key`,
# masked first, which the loading step passes as SOPS_AGE_KEY exactly where the
# guide passes the repository secret. The person's identity that stored the
# values is deleted before the step ends, so only the runner's opens anything
# afterwards. The stored values are written under $RUNNER_TEMP/guide-ci/values
# for the steps that compare what was delivered with what was stored.
set -euo pipefail

directory=$1
state=$RUNNER_TEMP/guide-ci
mkdir -p "$state/values"
chmod 0700 "$state"

age-keygen -pq=false -o "$state/alice.txt" 2>/dev/null
age-keygen -pq=false -o "$state/ci.txt" 2>/dev/null
alice=$(age-keygen -y "$state/alice.txt")
ci=$(age-keygen -y "$state/ci.txt")
key=$(grep '^AGE-SECRET-KEY-' "$state/ci.txt")
echo "::add-mask::$key"

# Shell syntax, a `%` the mask command must escape, and in the second value
# more than one line and a trailing newline.
# shellcheck disable=SC2016
db_password='guide-ci $(not run) "q" %41 ;&|'
stripe_key=$'sk_test_guide_ci_first_line\nsecond line 100% of it\n'
printf '%s' "$db_password" >"$state/values/DB_PASSWORD"
printf '%s' "$stripe_key" >"$state/values/STRIPE_KEY"
printf 'postgres://shop:%s@localhost/shop' "$db_password" >"$state/values/DATABASE_URL"

mkdir "$directory"
cd "$directory"
git init -q
git config user.name guide-ci
git config user.email guide-ci@example.invalid
cat >safix.toml <<EOF
[project]
name = "shop"
revision = "1.0"

[users.alice]
recipient = "$alice"

[users.ci]
recipient = "$ci"

[profiles.default]
DB_PASSWORD = { held_by = "alice", shared_with = ["ci"] }
STRIPE_KEY = { held_by = "alice", shared_with = ["ci"] }
DATABASE_URL = { composed = "postgres://shop:\${DB_PASSWORD}@localhost/shop" }

[scopes.server]
secrets = ["DATABASE_URL", "STRIPE_KEY"]
EOF
cp "$GITHUB_WORKSPACE/.github/guide-ci/deploy.sh" deploy.sh
safix fix --yes
git add -A
git commit -qm "safix: grant the CI runner the server scope"
SOPS_AGE_KEY_FILE=$state/alice.txt safix set alice db_password <"$state/values/DB_PASSWORD"
SOPS_AGE_KEY_FILE=$state/alice.txt safix set alice stripe_key <"$state/values/STRIPE_KEY"
rm -f "$state/alice.txt" "$state/ci.txt"

printf 'key=%s\n' "$key" >>"$GITHUB_OUTPUT"
