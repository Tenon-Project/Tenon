#!/bin/sh
set -eu

force=0
add_missing=0
while [ $# -gt 0 ]; do
    case "$1" in
        --force)
            force=1
            shift
            ;;
        --add-missing)
            add_missing=1
            shift
            ;;
        --)
            shift
            break
            ;;
        -*)
            printf 'unknown option: %s\n' "$1" >&2
            exit 64
            ;;
        *)
            break
            ;;
    esac
done
if [ "$force" -eq 1 ] && [ "$add_missing" -eq 1 ]; then
    printf '--force and --add-missing cannot be combined\n' >&2
    exit 64
fi

target_dir=${1:-./data/secrets/gitea}
umask 077
mkdir -p "$target_dir"
chmod 700 "$target_dir"

secret_names='db_password secret_key internal_token lfs_jwt_secret oauth2_jwt_secret minio_access_key minio_secret_key backup_minio_access_key backup_minio_secret_key inventory_minio_access_key inventory_minio_secret_key restore_minio_access_key restore_minio_secret_key lfs_verify_minio_access_key lfs_verify_minio_secret_key'
if [ "$force" -ne 1 ] && [ "$add_missing" -ne 1 ]; then
    for name in $secret_names; do
        if [ -e "$target_dir/$name" ]; then
            printf 'refusing to overwrite existing Gitea secrets; use --force: %s\n' "$target_dir/$name" >&2
            exit 73
        fi
    done
fi

write_secret() {
    target="$1"
    value="$2"
    if [ "$add_missing" -eq 1 ] && [ -e "$target" ]; then
        return
    fi
    (umask 077 && printf '%s\n' "$value" > "$target")
    chmod 600 "$target"
}

write_secret "$target_dir/db_password" "$(openssl rand -hex 32)"
write_secret "$target_dir/secret_key" "$(openssl rand -hex 32)"
write_secret "$target_dir/internal_token" "$(openssl rand -hex 32)"
new_jwt_secret() {
    openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
}

write_secret "$target_dir/lfs_jwt_secret" "$(new_jwt_secret)"
write_secret "$target_dir/oauth2_jwt_secret" "$(new_jwt_secret)"
write_secret "$target_dir/minio_access_key" "GITEA$(openssl rand -hex 8 | tr '[:lower:]' '[:upper:]')"
write_secret "$target_dir/minio_secret_key" "$(openssl rand -hex 32)"
write_secret "$target_dir/backup_minio_access_key" "GITEABACKUP$(openssl rand -hex 6 | tr '[:lower:]' '[:upper:]')"
write_secret "$target_dir/backup_minio_secret_key" "$(openssl rand -hex 32)"
write_secret "$target_dir/inventory_minio_access_key" "GITEAINVENTORY$(openssl rand -hex 5 | tr '[:lower:]' '[:upper:]')"
write_secret "$target_dir/inventory_minio_secret_key" "$(openssl rand -hex 32)"
write_secret "$target_dir/restore_minio_access_key" "GITEARESTORE$(openssl rand -hex 6 | tr '[:lower:]' '[:upper:]')"
write_secret "$target_dir/restore_minio_secret_key" "$(openssl rand -hex 32)"
write_secret "$target_dir/lfs_verify_minio_access_key" "GITEALFSVERIFY$(openssl rand -hex 5 | tr '[:lower:]' '[:upper:]')"
write_secret "$target_dir/lfs_verify_minio_secret_key" "$(openssl rand -hex 32)"

if [ "$add_missing" -eq 1 ]; then
    printf 'added missing Gitea secret files in %s\n' "$target_dir"
else
    printf 'generated Gitea secret files in %s\n' "$target_dir"
fi
