#!/usr/bin/env bash
# Runs a command, and where it takes longer than $1 minutes, shows what the
# cranix processes and tests wait for and ends it.
#
#   scripts/test-watch.sh MINUTES COMMAND...
set -uo pipefail

minutes=$1; shift
# The processes below process $1, but for those of the watcher.
below() {
  local pid
  for pid in $(pgrep -P "$1"); do
    [ "$pid" = "$watcher" ] && continue
    echo "$pid"
    below "$pid"
  done
}

# The command runs in the foreground: a shell has what it starts in the
# background ignore SIGINT, which tests send.
script=$$
(
  watcher=$(sh -c 'echo $PPID')
  sleep $((minutes * 60))
  echo "::group::still running after $minutes minutes"
  running=$(below "$script")
  for pid in $running; do
    ps -o pid=,ppid=,etime=,stat=,wchan=,args= -p "$pid" | cut -c1-300
  done
  for pid in $running; do
    ps -o args= -p "$pid" | grep -qE 'target/(debug|release)' || continue
    echo "== $pid"
    ls -l "/proc/$pid/fd" 2> /dev/null
    if command -v gdb > /dev/null; then
      sudo -n gdb -p "$pid" -batch -ex 'thread apply all bt 25' 2> /dev/null | grep -E '^(Thread|#)'
    elif command -v sample > /dev/null; then
      sample "$pid" 1 2> /dev/null | sed -n '/^Call graph/,/^Total/p' | cut -c1-200 | head -150
    fi
  done
  echo "::endgroup::"
  [ -z "$running" ] || kill $running 2> /dev/null
) &
watcher=$!
"$@"
status=$?
children=$(pgrep -P "$watcher")
kill "$watcher" $children 2> /dev/null
exit "$status"
