#!/bin/sh
set -eu

umask 077

fail() {
    printf 'gitea backup: %s\n' "$1" >&2
    exit 64
}

read_secret() {
    secret_path="$1"
    secret_label="$2"
    if [ ! -r "$secret_path" ]; then
        fail "required secret is not readable: $secret_label"
    fi
    secret_value=$(cat "$secret_path")
    if [ -z "$secret_value" ]; then
        fail "required secret is empty: $secret_label"
    fi
    case "$secret_value" in
        *'
'*)
            fail "secret must contain exactly one line: $secret_label"
            ;;
    esac
    printf '%s' "$secret_value"
}

validate_backup_set_id() {
    value="$1"
    length=$(printf '%s' "$value" | wc -c | tr -d ' ')
    case "$value" in
        ''|.*|*..*|*[!A-Za-z0-9._-]*) fail 'backup set id has unsupported characters' ;;
    esac
    case "$length" in
        *[!0-9]*|'') fail 'backup set id length is invalid' ;;
    esac
    if [ "$length" -lt 8 ] || [ "$length" -gt 128 ]; then
        fail 'backup set id length must be between 8 and 128 characters'
    fi
}

backup_set_id=${GITEA_BACKUP_SET_ID:-}
validate_backup_set_id "$backup_set_id"

maintenance_lease_id=${GITEA_MAINTENANCE_LEASE_ID:-}
validate_backup_set_id "$maintenance_lease_id"
maintenance_lease_path=${GITEA_MAINTENANCE_LEASE_PATH:-/maintenance/lease.json}

read_maintenance_state() {
    python3 - "$maintenance_lease_path" "$maintenance_lease_id" <<'PY'
import json
import sys

path, expected_lease_id = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as lease_file:
        lease = json.load(lease_file)
except (OSError, json.JSONDecodeError) as error:
    raise SystemExit("maintenance lease is missing or malformed") from error
if set(lease) != {"schema_version", "lease_id", "started_at_utc", "state"}:
    raise SystemExit("maintenance lease has unknown or missing fields")
if lease["schema_version"] != 1 or lease["lease_id"] != expected_lease_id:
    raise SystemExit("maintenance lease identity is invalid")
if lease["state"] not in {"active", "backup_completed"}:
    raise SystemExit("maintenance lease is not available for backup")
print(lease["state"])
PY
}

write_maintenance_state() {
    next_state="$1"
    python3 - "$maintenance_lease_path" "$maintenance_lease_id" "$next_state" <<'PY'
import json
import os
import sys

path, expected_lease_id, next_state = sys.argv[1:]
with open(path, encoding="utf-8") as lease_file:
    lease = json.load(lease_file)
if set(lease) != {"schema_version", "lease_id", "started_at_utc", "state"}:
    raise SystemExit("maintenance lease has unknown or missing fields")
if lease["schema_version"] != 1 or lease["lease_id"] != expected_lease_id:
    raise SystemExit("maintenance lease identity is invalid")
if lease["state"] not in {"active", "backup_completed"}:
    raise SystemExit("maintenance lease state cannot be updated after backup")
lease["state"] = next_state
temporary_path = f"{path}.tmp.{os.getpid()}"
with open(temporary_path, "w", encoding="utf-8") as temporary_file:
    json.dump(lease, temporary_file, sort_keys=True, separators=(",", ":"))
    temporary_file.flush()
    os.fsync(temporary_file.fileno())
os.chmod(temporary_path, 0o600)
os.replace(temporary_path, path)
directory_fd = os.open(os.path.dirname(path), os.O_DIRECTORY)
try:
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
PY
}

read_maintenance_state >/dev/null

repository_root=${GITEA_REPOSITORY_ROOT:-/data/git/repositories}
config_path=${GITEA_CONFIG_PATH:-/data/gitea/conf/app.ini}
if [ "$repository_root" != '/data/git/repositories' ] || [ "$config_path" != '/data/gitea/conf/app.ini' ]; then
    fail 'repository and configuration paths are fixed to the Gitea data volume'
fi
if [ ! -d "$repository_root" ] || [ ! -r "$config_path" ]; then
    fail 'Gitea repository volume or configuration is not readable'
fi

tmp_dir=$(mktemp -d /tmp/gitea-backup.XXXXXX)
chmod 0700 "$tmp_dir"
export RC_CONFIG_DIR="$tmp_dir/rc"
mkdir -p "$RC_CONFIG_DIR"
chmod 0700 "$RC_CONFIG_DIR"
cleanup() {
    status=$?
    unset RC_CONFIG_DIR PGPASSWORD db_password backup_access_key backup_secret_key inventory_access_key inventory_secret_key
    rm -rf "$tmp_dir"
    return "$status"
}
trap cleanup EXIT HUP INT TERM

db_password=$(read_secret "${GITEA_DB_PASSWORD_FILE:-/run/secrets/gitea_db_password}" gitea_db_password)
backup_access_key=$(read_secret /run/secrets/gitea_backup_minio_access_key gitea_backup_minio_access_key)
backup_secret_key=$(read_secret /run/secrets/gitea_backup_minio_secret_key gitea_backup_minio_secret_key)
inventory_access_key=$(read_secret /run/secrets/gitea_inventory_minio_access_key gitea_inventory_minio_access_key)
inventory_secret_key=$(read_secret /run/secrets/gitea_inventory_minio_secret_key gitea_inventory_minio_secret_key)

rustfs_url=${GITEA_RUSTFS_URL:-http://rustfs:9000}
db_host=${GITEA_DB_HOST:-postgres}
db_port=${GITEA_DB_PORT:-5432}
db_name=${GITEA_DB_NAME:-gitea}
db_user=${GITEA_DB_USER:-gitea}

rc alias set backup "$rustfs_url" "$backup_access_key" "$backup_secret_key" >/dev/null
rc alias set inventory "$rustfs_url" "$inventory_access_key" "$inventory_secret_key" >/dev/null

upload_immutable() {
    artifact_path="$1"
    artifact_name="$2"

    target="backup/gitea-backup/sets/$backup_set_id/$artifact_name"
    if rc stat "$target" >/dev/null 2>&1; then
        fail "backup set id already contains an immutable artifact: $artifact_name"
    fi
    rc cp "$artifact_path" "$target" >/dev/null ||
        fail "unable to upload immutable backup artifact: $artifact_name"
}

export PGPASSWORD="$db_password"
pg_dump \
    --format=custom \
    --no-owner \
    --no-privileges \
    --host "$db_host" \
    --port "$db_port" \
    --username "$db_user" \
    --file "$tmp_dir/database.dump" \
    "$db_name"
unset PGPASSWORD

tar -C /data/git -cf "$tmp_dir/repositories.tar" repositories

host_key_list="$tmp_dir/config-and-ssh-files.list"
printf '%s\n' 'gitea/conf/app.ini' > "$host_key_list"
find /data/ssh -xdev -maxdepth 1 -type f -name 'ssh_host_*_key*' -print | \
    sed 's#^/data/##' >> "$host_key_list"
if [ "$(wc -l < "$host_key_list" | tr -d ' ')" -le 1 ]; then
    fail 'Gitea SSH host keys are missing from the data volume'
fi
tar -C /data -cf "$tmp_dir/config-and-ssh.tar" -T "$host_key_list"

# --versions captures the exact object-version inventory without granting the
# backup writer read access to the live Gitea bucket.
rc --json ls --recursive --versions inventory/gitea | \
    python3 /opt/tenon/gitea/rustfs_inventory.py > "$tmp_dir/s3-inventory.jsonl"

(
    cd "$tmp_dir"
    sha256sum database.dump repositories.tar config-and-ssh.tar s3-inventory.jsonl
) > "$tmp_dir/checksums.sha256"

backup_timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
python3 - "$backup_set_id" "$backup_timestamp" "$tmp_dir/checksums.sha256" > "$tmp_dir/manifest.json" <<'PY'
import json
import pathlib
import re
import sys

backup_set_id, completed_at, checksums_path = sys.argv[1:]
artifact_directory = pathlib.Path(checksums_path).parent
artifacts = []
with open(checksums_path, encoding="ascii") as checksums:
    for line in checksums:
        digest, name = line.strip().split(maxsplit=1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SystemExit("invalid SHA-256 generated for backup artifact")
        with open(artifact_directory / name, "rb") as artifact:
            artifact.seek(0, 2)
            size_bytes = artifact.tell()
        artifacts.append({"name": name, "sha256": digest, "size_bytes": size_bytes})
document = {
    "schema_version": 1,
    "backup_set_id": backup_set_id,
    "completed_at_utc": completed_at,
    "artifacts": artifacts,
}
print(json.dumps(document, sort_keys=True, separators=(",", ":")))
PY

# A set becomes recoverable only when this final manifest upload succeeds.
for artifact_name in database.dump repositories.tar config-and-ssh.tar s3-inventory.jsonl; do
    upload_immutable "$tmp_dir/$artifact_name" "$artifact_name"
done
upload_immutable "$tmp_dir/manifest.json" manifest.json
write_maintenance_state backup_completed

unset db_password backup_access_key backup_secret_key inventory_access_key inventory_secret_key
printf 'gitea backup: completed immutable backup set %s\n' "$backup_set_id"
