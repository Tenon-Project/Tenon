#!/bin/sh
set -eu

unset TENON_SYSTEM_SYNC_PID
if SKIP_READY_DB_ACCESS=1 python manage.py prepare_panel; then
    export TENON_SYSTEM_SYNC_PID=$$
else
    status=$?
    [ "$status" -eq 75 ] || exit "$status"
fi
exec "$@"
