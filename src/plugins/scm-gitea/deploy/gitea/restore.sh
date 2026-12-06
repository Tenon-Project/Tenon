#!/bin/sh
set -eu

umask 077

fail() {
    printf 'gitea restore: %s\n' "$1" >&2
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

backup_set_id=${GITEA_RESTORE_SET_ID:-}
validate_backup_set_id "$backup_set_id"

maintenance_lease_id=${GITEA_MAINTENANCE_LEASE_ID:-}
validate_backup_set_id "$maintenance_lease_id"
maintenance_lease_path=${GITEA_MAINTENANCE_LEASE_PATH:-/maintenance/lease.json}

verify_maintenance_lease() {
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
    raise SystemExit("maintenance lease is not available for restore")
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
allowed_previous_states = {
    "restoring": {"active", "backup_completed"},
    "restore_verified": {"restoring"},
}
if next_state not in allowed_previous_states or lease["state"] not in allowed_previous_states[next_state]:
    raise SystemExit("maintenance lease state cannot be updated for restore")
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

verify_maintenance_lease

repository_root=${GITEA_REPOSITORY_ROOT:-/data/git/repositories}
config_path=${GITEA_CONFIG_PATH:-/data/gitea/conf/app.ini}
if [ "$repository_root" != '/data/git/repositories' ] || [ "$config_path" != '/data/gitea/conf/app.ini' ]; then
    fail 'repository and configuration paths are fixed to the Gitea data volume'
fi

tmp_dir=$(mktemp -d /tmp/gitea-restore.XXXXXX)
chmod 0700 "$tmp_dir"
export RC_CONFIG_DIR="$tmp_dir/rc"
mkdir -p "$RC_CONFIG_DIR"
chmod 0700 "$RC_CONFIG_DIR"
cleanup() {
    status=$?
    unset RC_CONFIG_DIR PGPASSWORD db_password restore_access_key restore_secret_key inventory_access_key inventory_secret_key
    rm -rf "$tmp_dir"
    return "$status"
}
trap cleanup EXIT HUP INT TERM

db_password=$(read_secret "${GITEA_DB_PASSWORD_FILE:-/run/secrets/gitea_db_password}" gitea_db_password)
restore_access_key=$(read_secret /run/secrets/gitea_restore_minio_access_key gitea_restore_minio_access_key)
restore_secret_key=$(read_secret /run/secrets/gitea_restore_minio_secret_key gitea_restore_minio_secret_key)
inventory_access_key=$(read_secret /run/secrets/gitea_inventory_minio_access_key gitea_inventory_minio_access_key)
inventory_secret_key=$(read_secret /run/secrets/gitea_inventory_minio_secret_key gitea_inventory_minio_secret_key)
lfs_verify_access_key=$(read_secret /run/secrets/gitea_lfs_verify_minio_access_key gitea_lfs_verify_minio_access_key)
lfs_verify_secret_key=$(read_secret /run/secrets/gitea_lfs_verify_minio_secret_key gitea_lfs_verify_minio_secret_key)
rustfs_url=${GITEA_RUSTFS_URL:-http://rustfs:9000}
db_host=${GITEA_DB_HOST:-postgres}
db_port=${GITEA_DB_PORT:-5432}
db_name=${GITEA_DB_NAME:-gitea}
db_user=${GITEA_DB_USER:-gitea}

rc alias set restore "$rustfs_url" "$restore_access_key" "$restore_secret_key" >/dev/null
rc alias set inventory "$rustfs_url" "$inventory_access_key" "$inventory_secret_key" >/dev/null
rc alias set lfs_verify "$rustfs_url" "$lfs_verify_access_key" "$lfs_verify_secret_key" >/dev/null
rc cp "restore/gitea-backup/sets/$backup_set_id/manifest.json" "$tmp_dir/manifest.json" >/dev/null
rc --json ls --recursive --versions "restore/gitea-backup/sets/$backup_set_id/" | \
    python3 /opt/tenon/gitea/rustfs_inventory.py > "$tmp_dir/object-list.jsonl"

python3 - "$backup_set_id" "$tmp_dir/manifest.json" "$tmp_dir/object-list.jsonl" > "$tmp_dir/restore-plan.txt" <<'PY'
import datetime as dt
import json
import re
import sys

backup_set_id, manifest_path, object_list_path = sys.argv[1:]
expected_names = {
    "database.dump",
    "repositories.tar",
    "config-and-ssh.tar",
    "s3-inventory.jsonl",
}
with open(manifest_path, encoding="utf-8") as manifest_file:
    manifest = json.load(manifest_file)
if set(manifest) != {"schema_version", "backup_set_id", "completed_at_utc", "artifacts"}:
    raise SystemExit("backup manifest has unknown or missing fields")
if manifest["schema_version"] != 1 or manifest["backup_set_id"] != backup_set_id:
    raise SystemExit("backup manifest identity or schema is invalid")
try:
    dt.datetime.strptime(manifest["completed_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
except (TypeError, ValueError) as error:
    raise SystemExit("backup manifest completion timestamp is invalid") from error
artifacts = manifest["artifacts"]
if not isinstance(artifacts, list) or len(artifacts) != len(expected_names):
    raise SystemExit("backup manifest artifact count is invalid")
seen_names = set()
plan = []
for artifact in artifacts:
    if not isinstance(artifact, dict) or set(artifact) != {"name", "sha256", "size_bytes"}:
        raise SystemExit("backup manifest artifact fields are invalid")
    name = artifact["name"]
    digest = artifact["sha256"]
    size_bytes = artifact["size_bytes"]
    if name not in expected_names or name in seen_names:
        raise SystemExit("backup manifest artifact name is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SystemExit("backup manifest checksum is invalid")
    if not isinstance(size_bytes, int) or size_bytes < 0:
        raise SystemExit("backup manifest artifact size is invalid")
    seen_names.add(name)
    plan.append((name, digest, size_bytes))
if seen_names != expected_names:
    raise SystemExit("backup manifest is incomplete")

expected_keys = {"manifest.json"}
expected_keys.update(expected_names)
actual_versions = {}
with open(object_list_path, encoding="utf-8") as object_list:
    for line in object_list:
        entry = json.loads(line)
        entry_type = entry.get("type")
        if entry_type == "folder":
            continue
        if entry_type not in ("", "file"):
            raise SystemExit("backup object listing has an unsupported entry type")
        key = entry.get("key")
        if not isinstance(key, str):
            raise SystemExit("backup object listing is malformed")
        for bucket_prefix in ("restore/gitea-backup/", "gitea-backup/"):
            if key.startswith(bucket_prefix):
                key = key[len(bucket_prefix):]
                break
        if entry.get("isDeleteMarker") is True:
            raise SystemExit("backup set contains a delete marker")
        version_id = entry.get("versionId")
        if not isinstance(version_id, str) or not version_id:
            raise SystemExit("backup object version is missing")
        if key in actual_versions:
            raise SystemExit("backup set contains multiple object versions")
        actual_versions[key] = version_id
if set(actual_versions) != expected_keys:
    raise SystemExit("backup set contains unknown, missing, or unsafe objects")

for name, digest, size_bytes in sorted(plan):
    print(name, digest, size_bytes, actual_versions[name])
PY

while read -r artifact_name expected_digest expected_size expected_version_id; do
    [ -n "$artifact_name" ] || fail 'backup manifest restore plan is malformed'
    rc cp --version-id "$expected_version_id" \
        "restore/gitea-backup/sets/$backup_set_id/$artifact_name" \
        "$tmp_dir/$artifact_name" >/dev/null
    actual_size=$(wc -c < "$tmp_dir/$artifact_name" | tr -d ' ')
    actual_digest=$(sha256sum "$tmp_dir/$artifact_name" | awk '{print $1}')
    if [ "$actual_size" != "$expected_size" ] || [ "$actual_digest" != "$expected_digest" ]; then
        fail "backup artifact checksum or size verification failed: $artifact_name"
    fi
done < "$tmp_dir/restore-plan.txt"

# R12 deliberately retains the live object bucket rather than trying to copy
# Git LFS data through the backup job. The restore identity can only list
# object versions, so it detects any post-backup RustFS drift without gaining
# access to object contents.
rc --json ls --recursive --versions inventory/gitea | \
    python3 /opt/tenon/gitea/rustfs_inventory.py > "$tmp_dir/current-s3-inventory.jsonl"
python3 - "$tmp_dir/s3-inventory.jsonl" "$tmp_dir/current-s3-inventory.jsonl" <<'PY'
import json
import sys


def normalized_entries(path):
    entries = []
    with open(path, encoding="utf-8") as inventory:
        for line in inventory:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                raise SystemExit("RustFS version inventory is malformed")
            if entry.get("type") == "folder":
                continue
            key = entry.get("key")
            if not isinstance(key, str) or not key:
                raise SystemExit("RustFS version inventory is malformed")
            entries.append(json.dumps(entry, sort_keys=True, separators=(",", ":")))
    return sorted(entries)


if normalized_entries(sys.argv[1]) != normalized_entries(sys.argv[2]):
    raise SystemExit("live RustFS object-version inventory differs from backup")
PY

python3 - "$tmp_dir/repositories.tar" "$tmp_dir/config-and-ssh.tar" "$tmp_dir/s3-inventory.jsonl" <<'PY'
import json
import pathlib
import re
import tarfile
import sys

repositories_tar, config_tar, inventory_path = sys.argv[1:]

def safe_member(member):
    path = pathlib.PurePosixPath(member.name)
    if member.name.startswith("/") or ".." in path.parts or not (member.isdir() or member.isreg()):
        raise SystemExit("backup archive contains an unsafe member")

with tarfile.open(repositories_tar) as archive:
    members = archive.getmembers()
    if not members:
        raise SystemExit("repository backup archive is empty")
    for member in members:
        safe_member(member)
        if member.name != "repositories" and not member.name.startswith("repositories/"):
            raise SystemExit("repository backup archive has an unexpected path")

with tarfile.open(config_tar) as archive:
    members = archive.getmembers()
    names = set()
    for member in members:
        safe_member(member)
        names.add(member.name)
        if member.isdir() and member.name in {"gitea", "gitea/conf", "ssh"}:
            continue
        if member.name == "gitea/conf/app.ini":
            continue
        if not (
            member.name.startswith("ssh/")
            and "/" not in member.name[len("ssh/"):]
            and re.fullmatch(r"ssh_host_[A-Za-z0-9_]+_key(?:\.pub)?", member.name[len("ssh/"):])
        ):
            raise SystemExit("configuration backup archive has an unexpected path")
    if "gitea/conf/app.ini" not in names or not any(name.startswith("ssh/ssh_host_") for name in names):
        raise SystemExit("configuration backup archive is incomplete")

with open(inventory_path, encoding="utf-8") as inventory:
    for line in inventory:
        entry = json.loads(line)
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
            raise SystemExit("RustFS inventory/version manifest is malformed")
PY

# All potentially attacker-controlled backup bytes are verified before this
# point. The write order intentionally follows the restore contract.
write_maintenance_state restoring
export PGPASSWORD="$db_password"
pg_restore \
    --clean \
    --if-exists \
    --no-owner \
    --no-privileges \
    --host "$db_host" \
    --port "$db_port" \
    --username "$db_user" \
    --dbname "$db_name" \
    "$tmp_dir/database.dump"
unset PGPASSWORD

rm -rf "$repository_root"
mkdir -p /data/git
tar -C /data/git -xf "$tmp_dir/repositories.tar"

rm -f "$config_path"
find /data -xdev -type f -name 'ssh_host_*' -delete
tar -C /data -xf "$tmp_dir/config-and-ssh.tar"

# The fixed Gitea image runs its service as the ``git`` user (1000:1000).
# Restore runs as root only to replace the mounted data volume, so reset the
# ownership before Gitea is allowed to read its restored configuration or keys.
chown -R 1000:1000 "$repository_root" /data/gitea/conf /data/ssh

repository_list="$tmp_dir/repositories.list"
find "$repository_root" -type d -name '*.git' -print > "$repository_list"
repository_count=$(wc -l < "$repository_list" | tr -d ' ')
if [ "$repository_count" -eq 0 ]; then
    fail 'restored repository volume does not contain any bare repositories'
fi
while IFS= read -r repository; do
    if ! git --git-dir="$repository" fsck --no-dangling; then
        fail 'restored repository Git consistency check failed'
    fi
done < "$repository_list"

# The Gitea service stays blocked by the maintenance lease while every LFS
# pointer reachable from restored Git history is matched against its object.
while IFS= read -r repository; do
    git --git-dir="$repository" rev-list --objects --all | while read -r object_id object_path; do
        [ -n "$object_id" ] || continue
        pointer=$(git --git-dir="$repository" cat-file -p "$object_id" 2>/dev/null || true)
        lfs_oid=$(printf '%s\n' "$pointer" | sed -n 's/^oid sha256:\([0-9a-f]\{64\}\)$/\1/p')
        [ -n "$lfs_oid" ] || continue
        lfs_prefix_one=${lfs_oid%${lfs_oid#??}}
        lfs_remainder=${lfs_oid#??}
        lfs_prefix_two=${lfs_remainder%${lfs_remainder#??}}
        actual_lfs_oid=$(rc cat "lfs_verify/gitea/lfs/$lfs_prefix_one/$lfs_prefix_two/${lfs_remainder#??}" | sha256sum | awk '{print $1}')
        if [ "$actual_lfs_oid" != "$lfs_oid" ]; then
            fail "restored LFS object checksum verification failed: $lfs_oid"
        fi
    done
done < "$repository_list"
write_maintenance_state restore_verified

unset db_password restore_access_key restore_secret_key inventory_access_key inventory_secret_key lfs_verify_access_key lfs_verify_secret_key
printf 'gitea restore: restored database, repository volume, RustFS version inventory, configuration, and SSH host keys for %s\n' "$backup_set_id"
