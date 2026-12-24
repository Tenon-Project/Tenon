#!/bin/sh
set -eu

python manage.py check_environment
python manage.py migrate --noinput
unset TENON_SYSTEM_SYNC_PID
if python manage.py shell --no-imports -c 'from src.apps.install.services.system_sync import sync_system_state_with_outcome; raise SystemExit(75 if sync_system_state_with_outcome().result is None else 0)'; then
    export TENON_SYSTEM_SYNC_PID=$$
else
    status=$?
    [ "$status" -eq 75 ] || exit "$status"
fi
if [ "${RUNTIME_PANEL_LOCAL_BOOTSTRAP:-false}" = "true" ]; then
    python manage.py sync_panel_local_runtime
fi
exec "$@"
