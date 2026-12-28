#!/bin/sh
set -eu

unset TENON_SYSTEM_SYNC_PID
if SKIP_READY_DB_ACCESS=1 python manage.py prepare_panel; then
    export TENON_SYSTEM_SYNC_PID=$$
else
    status=$?
    [ "$status" -eq 75 ] || exit "$status"
fi
if [ "${1:-}" = daphne ]; then
    export PGOPTIONS="${PGOPTIONS:--c statement_timeout=10000 -c lock_timeout=3000 -c idle_in_transaction_session_timeout=60000}"
    export TENON_CACHE_SOCKET_TIMEOUT="${TENON_CACHE_SOCKET_TIMEOUT:-2}"
fi
exec "$@"
