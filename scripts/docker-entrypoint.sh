#!/bin/sh
set -eu

python manage.py check_environment
python manage.py migrate --noinput
python manage.py shell -c "from src.apps.install.services.system_sync import sync_system_state; sync_system_state()"
if [ "${RUNTIME_PANEL_LOCAL_BOOTSTRAP:-false}" = "true" ]; then
    python manage.py sync_panel_local_runtime
fi
exec "$@"
