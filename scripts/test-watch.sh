#!/usr/bin/env bash
# Runs a command, and where it takes longer than $1 minutes, shows what the
# cranix processes and tests wait for and ends it.
#
#   scripts/test-watch.sh MINUTES COMMAND...
set -uo pipefail

minutes=$1; shift
"$@" &
command=$!
(
  sleep $((minutes * 60))
  echo "::group::still running after $minutes minutes"
  ps -eo pid,ppid,etime,stat,wchan:32,args 2> /dev/null || ps -axo pid,ppid,etime,stat,command
  for pid in $(pgrep -f 'target/(debug|release)'); do
    echo "== $pid: $(tr '\0' ' ' 2> /dev/null < "/proc/$pid/cmdline" | cut -c1-200)"
    ls -l "/proc/$pid/fd" 2> /dev/null
    if command -v gdb > /dev/null; then
      sudo -n gdb -p "$pid" -batch -ex 'thread apply all bt 25' 2> /dev/null | grep -E '^(Thread|#)'
    elif command -v sample > /dev/null; then
      sample "$pid" 1 2> /dev/null | sed -n '/^Call graph/,/^Total/p' | cut -c1-200 | head -150
    fi
  done
  echo "::endgroup::"
  pkill -f 'target/(debug|release)'
  kill "$command"
) &
watcher=$!
wait "$command"
status=$?
children=$(pgrep -P "$watcher")
kill "$watcher" $children 2> /dev/null
exit "$status"
