#!/usr/bin/env bash
# What the CI guide's `./deploy.sh` stands for in this repository's own run of
# the guide: it fails unless the two variables the loading step set are the
# values stored, then prints each one, so the job's log shows what the runner's
# masking makes of them. Every line it prints after the comparison should read
# `***` where a value stands.
set -euo pipefail

values=$RUNNER_TEMP/guide-ci/values
for name in DATABASE_URL STRIPE_KEY; do
  delivered=$(printf '%s' "${!name:?"$name is not set"}" | sha256sum)
  stored=$(sha256sum <"$values/$name")
  [ "$delivered" = "$stored" ] || {
    echo "deploy.sh: $name is not the value stored" >&2
    exit 1
  }
done
echo "deploy.sh: DATABASE_URL and STRIPE_KEY are the values stored"

echo "DATABASE_URL=$DATABASE_URL"
while IFS= read -r line; do
  echo "STRIPE_KEY line: $line"
done <<<"$STRIPE_KEY"
