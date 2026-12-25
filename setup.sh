#!/bin/sh
# Sets up, checks or removes the bridge. Run it from a clone of this project.
#   ./setup.sh              set up, or change an existing setup
#   ./setup.sh doctor       check both directions
#   ./setup.sh uninstall    remove what setup installed
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)

for python in python3 python3.13 python3.12; do
  if command -v "$python" >/dev/null 2>&1 &&
    "$python" -I -c 'import sys; raise SystemExit(sys.version_info < (3, 10))' 2>/dev/null; then
    break
  fi
  python=
done
if [ -z "$python" ]; then
  echo "Python 3.10 or newer is needed. On Ubuntu or Debian run: sudo apt install python3 python3-venv" >&2
  exit 1
fi

command=setup
case "${1:-}" in
  --uninstall)
    command=uninstall
    shift
    ;;
  doctor | uninstall)
    command=$1
    shift
    ;;
esac

# -B: a dry run must not even leave Python cache files behind.
PYTHONPATH="$ROOT/src" exec "$python" -B -m claude_grokbot_bridge "$command" "$@"
