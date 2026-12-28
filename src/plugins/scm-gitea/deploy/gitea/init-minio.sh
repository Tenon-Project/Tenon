#!/bin/sh
set -eu

read_secret() {
    value=$(cat "$1")
    if [ -z "$value" ]; then
        printf 'gitea rustfs init: empty secret file\n' >&2
        exit 64
    fi
    printf '%s' "$value"
}

runtime_access_key=$(read_secret /run/secrets/gitea_minio_access_key)
runtime_secret_key=$(read_secret /run/secrets/gitea_minio_secret_key)
backup_access_key=$(read_secret /run/secrets/gitea_backup_minio_access_key)
backup_secret_key=$(read_secret /run/secrets/gitea_backup_minio_secret_key)
inventory_access_key=$(read_secret /run/secrets/gitea_inventory_minio_access_key)
inventory_secret_key=$(read_secret /run/secrets/gitea_inventory_minio_secret_key)
restore_access_key=$(read_secret /run/secrets/gitea_restore_minio_access_key)
restore_secret_key=$(read_secret /run/secrets/gitea_restore_minio_secret_key)
lfs_verify_access_key=$(read_secret /run/secrets/gitea_lfs_verify_minio_access_key)
lfs_verify_secret_key=$(read_secret /run/secrets/gitea_lfs_verify_minio_secret_key)

max_attempts=${RUSTFS_INIT_MAX_ATTEMPTS:-60}
case "$max_attempts" in
    ''|0|*[!0-9]*)
        printf 'gitea rustfs init: RUSTFS_INIT_MAX_ATTEMPTS must be a positive integer\n' >&2
        exit 64
        ;;
esac

attempt=0
until rc alias set -- tenon "${RUSTFS_URL:-http://rustfs:9000}" "${RUSTFS_ACCESS_KEY:?RUSTFS_ACCESS_KEY is required}" "${RUSTFS_SECRET_KEY:?RUSTFS_SECRET_KEY is required}" >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge "$max_attempts" ]; then
        printf 'gitea rustfs init: unable to connect to RustFS after %s attempts\n' "$max_attempts" >&2
        exit 65
    fi
    sleep 2
done

rc bucket create --ignore-existing tenon/gitea >/dev/null
rc bucket create --ignore-existing tenon/gitea-backup >/dev/null
rc bucket version enable tenon/gitea >/dev/null
rc bucket version enable tenon/gitea-backup >/dev/null

rc bucket lifecycle rule import tenon/gitea /policies/rustfs-lifecycle-policy.json >/dev/null
lifecycle_readback=$(rc --json bucket lifecycle rule export tenon/gitea | tr -d '[:space:]')
case "$lifecycle_readback" in
    *'"id":"abort-incomplete-multipart-uploads"'*'"status":"Enabled"'*'"abortIncompleteMultipartUploadDays":1'*)
        ;;
    *)
        printf 'gitea rustfs init: stale multipart cleanup readback verification failed\n' >&2
        exit 66
        ;;
esac

if ! rc admin user info -- tenon "$runtime_access_key" >/dev/null 2>&1; then
    rc admin user add -- tenon "$runtime_access_key" "$runtime_secret_key" >/dev/null
fi
if ! rc admin user info -- tenon "$backup_access_key" >/dev/null 2>&1; then
    rc admin user add -- tenon "$backup_access_key" "$backup_secret_key" >/dev/null
fi
if ! rc admin user info -- tenon "$inventory_access_key" >/dev/null 2>&1; then
    rc admin user add -- tenon "$inventory_access_key" "$inventory_secret_key" >/dev/null
fi
if ! rc admin user info -- tenon "$restore_access_key" >/dev/null 2>&1; then
    rc admin user add -- tenon "$restore_access_key" "$restore_secret_key" >/dev/null
fi
if ! rc admin user info -- tenon "$lfs_verify_access_key" >/dev/null 2>&1; then
    rc admin user add -- tenon "$lfs_verify_access_key" "$lfs_verify_secret_key" >/dev/null
fi

rc admin policy create tenon gitea-runtime /policies/minio-runtime-policy.json >/dev/null
rc admin policy create tenon gitea-backup-writer /policies/minio-backup-policy.json >/dev/null
rc admin policy create tenon gitea-inventory-reader /policies/minio-inventory-policy.json >/dev/null
rc admin policy create tenon gitea-backup-restore /policies/minio-restore-policy.json >/dev/null
rc admin policy create tenon gitea-lfs-verify /policies/minio-lfs-verify-policy.json >/dev/null
rc admin policy attach tenon gitea-runtime --user="$runtime_access_key" >/dev/null
rc admin policy attach tenon gitea-backup-writer --user="$backup_access_key" >/dev/null
rc admin policy attach tenon gitea-inventory-reader --user="$inventory_access_key" >/dev/null
rc admin policy attach tenon gitea-backup-restore --user="$restore_access_key" >/dev/null
rc admin policy attach tenon gitea-lfs-verify --user="$lfs_verify_access_key" >/dev/null

unset runtime_access_key runtime_secret_key backup_access_key backup_secret_key inventory_access_key inventory_secret_key restore_access_key restore_secret_key lfs_verify_access_key lfs_verify_secret_key max_attempts attempt lifecycle_readback
