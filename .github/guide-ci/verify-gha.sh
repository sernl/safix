#!/usr/bin/env bash
# Proves, inside the run, what `safix env --format gha` has to do for the
# runner to hide the values: a mask command for every non-empty line of every
# delivered value and of every value composed into one, all of them written
# before the file GITHUB_ENV names is opened, and each variable appended in the
# heredoc form under a delimiter that occurs in no value.
#
# A workflow cannot read its own log, so whether the runner then shows `***` is
# left to the deploy step's output, read by eye. This step runs the loading
# step's command again with its standard output captured instead of logged, so
# it registers no mask of its own, and with GITHUB_ENV pointed at a pipe whose
# reader notes how much output there was when the pipe was opened. Nothing it
# prints holds a value.
set -euo pipefail

values=$RUNNER_TEMP/guide-ci/values
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkfifo "$work/env"
: >"$work/out"

(
  exec <"$work/env"
  wc -c <"$work/out" >"$work/out-at-open"
  cat >"$work/appended"
) &
reader=$!

if ! GITHUB_ENV=$work/env safix env --scope server --format gha ci >"$work/out"; then
  : >"$work/env"
  wait "$reader" || true
  echo "safix env --format gha failed" >&2
  exit 1
fi
wait "$reader"

fail() {
  echo "verify-gha: $*" >&2
  exit 1
}

total=$(wc -c <"$work/out")
[ "$(cat "$work/out-at-open")" = "$total" ] ||
  fail "GITHUB_ENV was opened when $(cat "$work/out-at-open") of $total bytes of mask commands had been written"
if grep -v '^::add-mask::' "$work/out" >/dev/null; then
  fail "standard output holds a line that is not a mask command"
fi

masks=0
for name in DATABASE_URL STRIPE_KEY DB_PASSWORD; do
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    [ -n "$line" ] || continue
    escaped=${line//%/%25}
    grep -Fxq -- "::add-mask::$escaped" "$work/out" || fail "no mask command for a line of $name"
    masks=$((masks + 1))
  done <"$values/$name"
done

IFS= read -rd '' appended <"$work/appended" || true
for name in DATABASE_URL STRIPE_KEY; do
  delimiter=$(sed -n "s/^$name<<\\(SAFIX_EOF_[0-9a-f]\\{32\\}\\)\$/\\1/p" "$work/appended")
  [ -n "$delimiter" ] || fail "$name is not appended in the heredoc form"
  IFS= read -rd '' value <"$values/$name" || true
  case $value in *"$delimiter"*) fail "$name's delimiter occurs in its value" ;; esac
  block="$name<<$delimiter"$'\n'"$value"$'\n'"$delimiter"$'\n'
  case $appended in *"$block"*) ;; *) fail "$name's appended value is not the stored one" ;; esac
done
if grep -q '^DB_PASSWORD' "$work/appended"; then
  fail "DB_PASSWORD, which the server scope does not deliver, was appended"
fi

echo "verify-gha: $masks mask commands, every one written before GITHUB_ENV was opened; DATABASE_URL and STRIPE_KEY appended in the heredoc form"
