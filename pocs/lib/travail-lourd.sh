# Shared heavy-job lock of this machine (one cargo build or test, WebAssembly build, node, smoke
# test or Chrome for Testing at a time, shared with the other sessions).
#
#   source travail-lourd.sh; heavy_lock "what runs"
#
# Takes the lock (a directory: mkdir is atomic), waits 30 s between tries, and releases it on exit,
# even on failure, but only if it is still this job's (`qui` names this process). A caller that already holds the lock exports TRAVAIL_LOURD_HELD=1 and nothing is
# taken or released here. The lock is never broken: if it is older than 3 hours, say so and keep
# waiting.
TRAVAIL_LOURD_LOCK="${TRAVAIL_LOURD_LOCK:-/Users/moon/work/remix/.travail-lourd.lock.d}"

heavy_lock() {
  # zsh runs an EXIT trap set in a function when the function returns: the lock would be released at
  # once and the job would run without it (09/12, 16:34). sh and bash keep the trap until the shell
  # exits.
  if [ -n "${ZSH_VERSION:-}" ]; then
    echo "travail-lourd.sh: run this script with sh or bash, not zsh" >&2
    exit 2
  fi
  if [ "${TRAVAIL_LOURD_HELD:-}" = 1 ]; then
    return 0
  fi
  local what="${1:-heavy job}" warned=0
  until mkdir "$TRAVAIL_LOURD_LOCK" 2>/dev/null; do
    if [ "$warned" = 0 ] && [ -n "$(find "$TRAVAIL_LOURD_LOCK" -maxdepth 0 -mmin +180 2>/dev/null)" ]; then
      echo "heavy lock: held for more than 3 hours by: $(cat "$TRAVAIL_LOURD_LOCK/qui" 2>/dev/null); not broken, waiting" >&2
      warned=1
    fi
    sleep 30
  done
  TRAVAIL_LOURD_MINE="agent kit: $what, $(date '+%d/%m %H:%M') [pid $$]"
  echo "$TRAVAIL_LOURD_MINE" > "$TRAVAIL_LOURD_LOCK/qui"
  export TRAVAIL_LOURD_HELD=1
  trap 'heavy_unlock' EXIT
  trap 'exit 130' INT TERM
}

# Releases the lock only if it is still this job's: a lock removed by another session and taken
# again by someone else is never removed here.
heavy_unlock() {
  if [ -n "${TRAVAIL_LOURD_MINE:-}" ] && [ "$(cat "$TRAVAIL_LOURD_LOCK/qui" 2>/dev/null)" = "$TRAVAIL_LOURD_MINE" ]; then
    rm -rf "$TRAVAIL_LOURD_LOCK"
  fi
}

# Whether this job still holds the lock (another session may have removed it meanwhile).
heavy_still_mine() {
  [ -n "${TRAVAIL_LOURD_MINE:-}" ] && [ "$(cat "$TRAVAIL_LOURD_LOCK/qui" 2>/dev/null)" = "$TRAVAIL_LOURD_MINE" ]
}
