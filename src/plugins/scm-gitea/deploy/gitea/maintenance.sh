#!/bin/sh
set -eu

fail() {
    printf 'gitea maintenance: %s\n' "$1" >&2
    exit 64
}

action=${1:-}
case "$action" in
    begin|release) ;;
    *) fail 'usage: maintenance.sh begin|release' ;;
esac

lease_id=${GITEA_MAINTENANCE_LEASE_ID:-}
case "$lease_id" in
    ''|.*|*..*|*[!A-Za-z0-9._-]*) fail 'maintenance lease id has unsupported characters' ;;
esac
lease_length=$(printf '%s' "$lease_id" | wc -c | tr -d ' ')
if [ "$lease_length" -lt 8 ] || [ "$lease_length" -gt 128 ]; then
    fail 'maintenance lease id length must be between 8 and 128 characters'
fi

compose_file=${GITEA_COMPOSE_FILE:-}
[ -n "$compose_file" ] || fail 'GITEA_COMPOSE_FILE is required'
[ -f "$compose_file" ] || fail 'GITEA_COMPOSE_FILE does not exist'
maintenance_volume=${GITEA_MAINTENANCE_VOLUME:-Tenon_gitea_maintenance}
maintenance_image=${GITEA_MAINTENANCE_IMAGE:-postgres:13-alpine@sha256:fb9065b6e3e213bdc07edd372a5b2a26245840b7fb65d1fd8b6700106d51805c}

if [ "$action" = begin ]; then
    docker compose -f "$compose_file" stop gitea
    if docker compose -f "$compose_file" ps --status running --services | grep -Fx gitea >/dev/null; then
        fail 'Gitea is still running; maintenance lease was not created'
    fi
    docker volume create "$maintenance_volume" >/dev/null
    docker run --rm \
        --mount "type=volume,source=$maintenance_volume,target=/maintenance" \
        -e GITEA_MAINTENANCE_LEASE_ID="$lease_id" \
        --entrypoint /bin/sh "$maintenance_image" -ec '
            umask 077
            test ! -e /maintenance/lease.json
            timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
            printf "{\"lease_id\":\"%s\",\"schema_version\":1,\"started_at_utc\":\"%s\",\"state\":\"active\"}" "$GITEA_MAINTENANCE_LEASE_ID" "$timestamp" > /maintenance/lease.json.tmp
            chmod 600 /maintenance/lease.json.tmp
            mv /maintenance/lease.json.tmp /maintenance/lease.json
        '
    printf 'gitea maintenance: lease %s active; run backup or restore before release\n' "$lease_id"
    exit 0
fi

docker run --rm \
    --mount "type=volume,source=$maintenance_volume,target=/maintenance" \
    -e GITEA_MAINTENANCE_LEASE_ID="$lease_id" \
    --entrypoint /bin/sh "$maintenance_image" -ec '
        test -f /maintenance/lease.json
        grep -F "\"lease_id\":\"$GITEA_MAINTENANCE_LEASE_ID\"" /maintenance/lease.json >/dev/null
        grep -Eq "\"state\":\"(backup_completed|restore_verified)\"" /maintenance/lease.json
        rm -f /maintenance/lease.json
    '
docker compose -f "$compose_file" start gitea
printf 'gitea maintenance: lease %s released and Gitea start requested\n' "$lease_id"
