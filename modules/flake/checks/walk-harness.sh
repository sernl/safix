#!/usr/bin/env bash
# Runs one of the walk.sh scripts under ../../../examples/ as a person at a
# terminal would, in the current directory. `safix` is replaced by a function
# that runs the real command on a pseudo-terminal whenever the subcommand asks
# a question, feeding the answer a person types: a yes for `init` and for
# `import --delete-source`, and for `set` the value twice. The value is
# $WALK_VALUE, `c0ffee-and-cream` when it is unset. Every other invocation is
# the command itself, unchanged.
#
# The pseudo-terminal is Python's `pty`, from $WALK_PYTHON, an absolute path
# into the check's closure. It behaves the same on linux and darwin, where
# util-linux `script` and the BSD `script` take different arguments and a
# darwin build has neither on PATH. A yes is written before the command asks,
# as a person typing ahead would. A value is written only once its prompt has
# appeared, because `set` discards whatever was typed before it showed the
# prompt, so that nothing typed ahead is stored as a value.
#
# The walk runs under `bash -x`, so a failing run's log shows every command up
# to the one that failed.
#
# Usage: WALK_PYTHON=/nix/store/…/bin/python3 walk-harness.sh <walk.sh>
set -euo pipefail

walk="$1"
safix_bin="$(command -v safix)"
walk_value="${WALK_VALUE:-c0ffee-and-cream}"
export safix_bin walk_value WALK_PYTHON

# Run the arguments on a pseudo-terminal, typing $1 into it, and exit with
# the command's own status. Carriage returns the terminal adds before each
# newline are dropped from what is printed.
on_a_terminal() {
  local answer="$1"
  shift
  printf '%s' "$answer" |
    "$WALK_PYTHON" -c '
import os, pty, sys
sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))
' "$@" | tr -d '\r'
  return "${PIPESTATUS[1]}"
}

# Run the arguments on a pseudo-terminal, typing $walk_value after each of the
# two prompts `set` shows, and exit with the command's own status.
on_value_prompts() {
  "$WALK_PYTHON" -c '
import os, pty, sys
value = os.environ["walk_value"].encode() + b"\n"
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
prompts = [b"value: ", b"again: "]
seen = b""
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
    seen += chunk
    if prompts and prompts[0] in seen:
        seen = seen.split(prompts.pop(0), 1)[1]
        os.write(fd, value)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
' "$@" | tr -d '\r'
  return "${PIPESTATUS[0]}"
}

safix() {
  case "$1" in
    init | import) on_a_terminal $'y\n' "$safix_bin" "$@" ;;
    set) on_value_prompts "$safix_bin" "$@" ;;
    *) "$safix_bin" "$@" ;;
  esac
}
export -f on_a_terminal on_value_prompts safix

bash -x "$walk"
