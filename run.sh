#!/bin/sh
# The relay is bin/beacon now; this stays for scripts that still name run.sh.
exec "$(dirname "$0")/bin/beacon" "$@"
