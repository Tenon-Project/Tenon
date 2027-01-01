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
    export TENON_ASGI_PROCESS=1
    if [ -z "${PGOPTIONS:-}" ] && [ -n "${TENON_PANEL_PGOPTIONS:-}" ]; then
        export PGOPTIONS="$TENON_PANEL_PGOPTIONS"
    fi
    export TENON_CACHE_SOCKET_TIMEOUT="${TENON_CACHE_SOCKET_TIMEOUT:-2}"
fi
exec "$@"
