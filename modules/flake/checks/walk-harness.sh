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
# darwin build has neither on PATH. An answer is written only once its prompt
# has appeared, because `init` and `set` discard whatever was typed before they
# asked. A command that prints nothing for 15 minutes is waiting for an answer
# nobody will type: it is killed and the walk fails, naming the prompts it
# never showed.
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

# Run a command on a pseudo-terminal, typing each answer after its prompt has
# appeared, and exit with the command's own status. Carriage returns the
# terminal adds before each newline are dropped from what is printed.
#
# Usage: on_prompts [<prompt> <answer>]... -- <command> [<argument>]...
on_prompts() {
  "$WALK_PYTHON" -c '
import os, pty, select, signal, sys
SILENCE = 900
split = sys.argv.index("--")
asked, command = sys.argv[1:split], sys.argv[split + 1:]
prompts = [(p.encode(), a.encode() + b"\n") for p, a in zip(asked[::2], asked[1::2])]
pid, fd = pty.fork()
if pid == 0:
    os.execv(command[0], command)
seen = b""
while True:
    if not select.select([fd], [], [], SILENCE)[0]:
        unseen = [p.decode() for p, _ in prompts]
        print(f"walk: no output for {SILENCE} seconds; prompts not shown: {unseen}", file=sys.stderr)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        sys.exit(1)
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
    seen += chunk
    if prompts and prompts[0][0] in seen:
        prompt, answer = prompts.pop(0)
        seen = seen.split(prompt, 1)[1]
        os.write(fd, answer)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
' "$@" | tr -d '\r'
  return "${PIPESTATUS[0]}"
}

safix() {
  case "$1" in
    init | import) on_prompts '[y/N] ' y -- "$safix_bin" "$@" ;;
    set | add) on_prompts 'value: ' "$walk_value" 'again: ' "$walk_value" -- "$safix_bin" "$@" ;;
    *) "$safix_bin" "$@" ;;
  esac
}
export -f on_prompts safix

bash -x "$walk"
