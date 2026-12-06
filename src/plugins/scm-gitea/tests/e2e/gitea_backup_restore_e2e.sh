#!/bin/sh
set -eu

repository_root=$(CDPATH= cd -- "$(dirname "$0")/../../../.." && pwd)
e2e_helpers="$repository_root/plugins/scm-gitea/tests/e2e"
backup_script="$repository_root/plugins/scm-gitea/deploy/gitea/backup.sh"
restore_script="$repository_root/plugins/scm-gitea/deploy/gitea/restore.sh"
operation_dockerfile="$repository_root/plugins/scm-gitea/deploy/gitea/backup.Dockerfile"

# 保持本演练完全独立：基础 E2E 不承担备份/恢复的启动、故障注入或清理责任。
for required_file in "$backup_script" "$restore_script" "$operation_dockerfile" \
    "$repository_root/plugins/scm-gitea/deploy/gitea/minio-restore-policy.json" \
    "$repository_root/plugins/scm-gitea/deploy/gitea/minio-lfs-verify-policy.json"; do
    if [ ! -f "$required_file" ]; then
        printf 'Gitea backup/restore E2E: required production file is missing: %s\n' "$required_file" >&2
        exit 1
    fi
done

git_client_image=${SM_CODE_SERVER_E2E_IMAGE:-tenon-code-server:e2e-current}
git_client_base_image=${SM_CODE_SERVER_E2E_BASE_IMAGE:-codercom/code-server:4.128.0@sha256:bd4a3a022ff016954bf9ae6ea0bce6c7eef96a69da4d2fe34552638f32d4820c}
operation_image=${GITEA_BACKUP_RESTORE_E2E_IMAGE:-tenon-gitea-backup-restore:e2e-current}
rustfs_image=${RUSTFS_IMAGE:-rustfs/rustfs:1.0.4@sha256:ed9210d6411d77ffceb70d94b964a3cb7d225983368bc25bebe01e995293dcc2}
rc_image=${RUSTFS_RC_IMAGE:-rustfs/rc:v0.1.37@sha256:7e93fd410a8fe51514f89373e093392c92095b98dc6140335fcfe956810c4c80}
run_id="$$-$(date +%s)"
network="sm-gitea-backup-e2e-$run_id"
postgres_container="$network-postgres"
s3_container="$network-s3"
gitea_container="$network-gitea"
gitea_volume="$network-gitea-data"
maintenance_volume="$network-gitea-maintenance"
workspace_volume="$network-workspace"
tmp_dir=$(mktemp -d "/tmp/$network.XXXXXX")
secret_dir="$tmp_dir/secrets"
stage=initializing

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        printf 'Gitea backup/restore E2E failed with status %s during %s; container logs follow.\n' \
            "$status" "$stage" >&2
        docker logs "$gitea_container" >&2 2>/dev/null || true
        docker logs "$s3_container" >&2 2>/dev/null || true
    fi
    docker rm -f "$gitea_container" "$s3_container" "$postgres_container" >/dev/null 2>&1 || true
    docker volume rm -f "$workspace_volume" "$gitea_volume" "$maintenance_volume" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    chmod 0700 "$secret_dir" >/dev/null 2>&1 || true
    rm -rf "$tmp_dir"
    return "$status"
}
trap cleanup EXIT HUP INT TERM

if ! docker image inspect "$git_client_image" >/dev/null 2>&1; then
    docker build \
        --pull=false \
        --build-arg "CODE_SERVER_BASE_IMAGE=$git_client_base_image" \
        -f "$repository_root/plugins/training-workspace/deploy/code-server/Dockerfile" \
        -t "$git_client_image" \
        "$repository_root"
fi
docker build --build-arg "RUSTFS_RC_IMAGE=$rc_image" -f "$operation_dockerfile" -t "$operation_image" "$repository_root"

"$repository_root/plugins/scm-gitea/scripts/generate_gitea_secrets.sh" "$secret_dir" >/dev/null
docker network create "$network" >/dev/null
docker volume create "$gitea_volume" >/dev/null
docker volume create "$maintenance_volume" >/dev/null
docker volume create "$workspace_volume" >/dev/null

docker run -d \
    --name "$postgres_container" \
    --network "$network" \
    --network-alias postgres \
    -e POSTGRES_USER=Tenon \
    -e POSTGRES_PASSWORD=tenon-e2e \
    -e POSTGRES_DB=sm_sys_data \
    postgres:13-alpine >/dev/null
docker run -d \
    --name "$s3_container" \
    --network "$network" \
    --network-alias s3 \
    -e RUSTFS_VOLUMES=/data \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 \
    -e RUSTFS_ACCESS_KEY=Tenon \
    -e RUSTFS_SECRET_KEY=Tenon123456 \
    "$rustfs_image" >/dev/null

stage=initializing_database_and_s3
docker run --rm \
    --network "$network" \
    -e POSTGRES_HOST=postgres \
    -e POSTGRES_USER=Tenon \
    -e POSTGRES_PASSWORD=tenon-e2e \
    -e POSTGRES_DB=sm_sys_data \
    -v "$secret_dir/db_password:/run/secrets/gitea_db_password:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/init-db.sh:/opt/tenon/gitea/init-db.sh:ro" \
        postgres:13-alpine /bin/sh /opt/tenon/gitea/init-db.sh
docker run --rm \
    --network "$network" \
    -e RUSTFS_URL=http://s3:9000 \
    -e RUSTFS_ACCESS_KEY=Tenon \
    -e RUSTFS_SECRET_KEY=Tenon123456 \
    -v "$secret_dir/minio_access_key:/run/secrets/gitea_minio_access_key:ro" \
    -v "$secret_dir/minio_secret_key:/run/secrets/gitea_minio_secret_key:ro" \
    -v "$secret_dir/backup_minio_access_key:/run/secrets/gitea_backup_minio_access_key:ro" \
    -v "$secret_dir/backup_minio_secret_key:/run/secrets/gitea_backup_minio_secret_key:ro" \
    -v "$secret_dir/inventory_minio_access_key:/run/secrets/gitea_inventory_minio_access_key:ro" \
    -v "$secret_dir/inventory_minio_secret_key:/run/secrets/gitea_inventory_minio_secret_key:ro" \
    -v "$secret_dir/restore_minio_access_key:/run/secrets/gitea_restore_minio_access_key:ro" \
    -v "$secret_dir/restore_minio_secret_key:/run/secrets/gitea_restore_minio_secret_key:ro" \
    -v "$secret_dir/lfs_verify_minio_access_key:/run/secrets/gitea_lfs_verify_minio_access_key:ro" \
    -v "$secret_dir/lfs_verify_minio_secret_key:/run/secrets/gitea_lfs_verify_minio_secret_key:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/init-minio.sh:/opt/tenon/gitea/init-minio.sh:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/minio-runtime-policy.json:/policies/minio-runtime-policy.json:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/minio-backup-policy.json:/policies/minio-backup-policy.json:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/minio-inventory-policy.json:/policies/minio-inventory-policy.json:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/minio-restore-policy.json:/policies/minio-restore-policy.json:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/minio-lfs-verify-policy.json:/policies/minio-lfs-verify-policy.json:ro" \
    -v "$repository_root/plugins/scm-gitea/deploy/gitea/rustfs-lifecycle-policy.json:/policies/rustfs-lifecycle-policy.json:ro" \
    --entrypoint /bin/sh \
    "$rc_image" /opt/tenon/gitea/init-minio.sh

start_gitea() {
    docker run -d \
        --name "$gitea_container" \
        --network "$network" \
        --network-alias gitea \
        -e GITEA_DOMAIN=git.e2e.invalid \
        -e GITEA_ROOT_URL=http://gitea:3000/ \
        -e GITEA_SSH_DOMAIN=git.e2e.invalid \
        -e GITEA_MINIO_ENDPOINT=s3:9000 \
        -e GITEA_MINIO_USE_SSL=false \
        -e GITEA_MINIO_SERVE_DIRECT=false \
        -v "$secret_dir/db_password:/run/secrets/gitea_db_password:ro" \
        -v "$secret_dir/secret_key:/run/secrets/gitea_secret_key:ro" \
        -v "$secret_dir/internal_token:/run/secrets/gitea_internal_token:ro" \
        -v "$secret_dir/lfs_jwt_secret:/run/secrets/gitea_lfs_jwt_secret:ro" \
        -v "$secret_dir/oauth2_jwt_secret:/run/secrets/gitea_oauth2_jwt_secret:ro" \
        -v "$secret_dir/minio_access_key:/run/secrets/gitea_minio_access_key:ro" \
        -v "$secret_dir/minio_secret_key:/run/secrets/gitea_minio_secret_key:ro" \
        -v "$repository_root/plugins/scm-gitea/deploy/gitea/entrypoint.sh:/usr/local/bin/tenon-gitea-entrypoint:ro" \
        -v "$gitea_volume:/data" \
        -v "$maintenance_volume:/run/tenon-maintenance:ro" \
        --entrypoint /usr/local/bin/tenon-gitea-entrypoint \
        gitea/gitea:1.26.4 /usr/bin/s6-svscan /etc/s6 >/dev/null

    attempt=0
    until docker exec "$gitea_container" wget -q -O - http://localhost:3000/api/healthz 2>/dev/null | \
        grep -Eq '"status"[[:space:]]*:[[:space:]]*"pass"'; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 90 ]; then
            exit 1
        fi
        sleep 2
    done
}

stage=starting_gitea
start_gitea

stage=creating_git_lfs_fixture
admin_username=backup-e2e-admin
admin_password=backup-e2e-admin-password-48
repo_name="backup-restore-$run_id"
docker exec --user git "$gitea_container" gitea admin user create \
    --username "$admin_username" \
    --email "$admin_username@users.invalid" \
    --password "$admin_password" \
    --admin \
    --must-change-password=false >/dev/null
token_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -u "$admin_username:$admin_password" \
    -H 'Content-Type: application/json' \
    --data '{"name":"backup-restore-e2e","scopes":["all"]}' \
    "http://gitea:3000/api/v1/users/$admin_username/tokens")
admin_token=$(printf '%s' "$token_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["id"] > 0; print(value["sha1"])')
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $admin_token" \
    -H 'Content-Type: application/json' \
    --data "{\"name\":\"$repo_name\",\"private\":true,\"default_branch\":\"main\"}" \
    http://gitea:3000/api/v1/user/repos >/dev/null

printf '%s\n' "$admin_token" > "$secret_dir/gitea-token"
chmod 0444 "$secret_dir/gitea-token"
coder_uid=$(docker run --rm --entrypoint id "$git_client_image" -u)
coder_gid=$(docker run --rm --entrypoint id "$git_client_image" -g)
case "$coder_uid:$coder_gid" in
    *[!0-9:]*|:|*:)
        printf 'Gitea backup/restore E2E: invalid Git/LFS client identity\n' >&2
        exit 1
        ;;
esac
docker run --rm \
    --user 0 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    "$git_client_image" -ec "mkdir -p /workspace/source /workspace/restored && chown -R $coder_uid:$coder_gid /workspace"
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    --mount "type=bind,source=$e2e_helpers,target=/opt/e2e,readonly" \
    -e HOME=/workspace \
    -e E2E_GITEA_USERNAME="$admin_username" \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        cd /workspace/source
        git init -b main
        git config user.name "Gitea Backup E2E"
        git config user.email backup-e2e@example.test
        git lfs install --local
        git config --global credential.helper /opt/e2e/gitea-git-credential-fixture.sh
        git config --global credential.useHttpPath true
        git config --global credential.interactive never
        git lfs track "*.bin"
        printf "backup restore fixture\n" > README.md
        dd if=/dev/urandom of=fixture.bin bs=1024 count=32 status=none
        sha256sum fixture.bin | awk "{print \$1}" > /workspace/lfs-oid
        git add .gitattributes README.md fixture.bin
        git commit -m fixture
        git remote add origin "http://gitea:3000/$E2E_GITEA_USERNAME/$E2E_REPOSITORY_NAME.git"
        git push -u origin main
        git rev-parse HEAD > /workspace/fixture-sha
    '
fixture_sha=$(docker run --rm --entrypoint sh --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/fixture-sha')
fixture_lfs_oid=$(docker run --rm --entrypoint sh --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/lfs-oid')
lfs_prefix_one=${fixture_lfs_oid%${fixture_lfs_oid#??}}
lfs_remainder=${fixture_lfs_oid#??}
lfs_prefix_two=${lfs_remainder%${lfs_remainder#??}}
lfs_object_key="lfs/$lfs_prefix_one/$lfs_prefix_two/${lfs_remainder#??}"

stage=stopping_for_consistent_backup
docker stop "$gitea_container" >/dev/null
docker rm "$gitea_container" >/dev/null
maintenance_lease_id="gitea-maintenance-$run_id"
docker run --rm \
    --mount "type=volume,source=$maintenance_volume,target=/maintenance" \
    -e GITEA_MAINTENANCE_LEASE_ID="$maintenance_lease_id" \
    alpine:3.20 sh -ec '
        umask 077
        timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        printf "{\"lease_id\":\"%s\",\"schema_version\":1,\"started_at_utc\":\"%s\",\"state\":\"active\"}" "$GITEA_MAINTENANCE_LEASE_ID" "$timestamp" > /maintenance/lease.json
        chmod 600 /maintenance/lease.json
    '
run_backup_set() {
    requested_backup_set="$1"
    docker run --rm \
        --network "$network" \
        --user 0:0 \
        --read-only \
        --tmpfs /tmp:rw,nosuid,noexec,size=268435456,mode=0700 \
        --security-opt no-new-privileges \
        --cap-drop ALL \
        --cap-add DAC_OVERRIDE \
        -e GITEA_BACKUP_SET_ID="$requested_backup_set" \
        -e GITEA_MAINTENANCE_LEASE_ID="$maintenance_lease_id" \
        -e GITEA_DB_HOST=postgres \
        -e GITEA_DB_PORT=5432 \
        -e GITEA_DB_NAME=gitea \
        -e GITEA_DB_USER=gitea \
        -e GITEA_RUSTFS_URL=http://s3:9000 \
        -v "$gitea_volume:/data:ro" \
        -v "$maintenance_volume:/maintenance" \
        -v "$secret_dir/db_password:/run/secrets/gitea_db_password:ro" \
        -v "$secret_dir/backup_minio_access_key:/run/secrets/gitea_backup_minio_access_key:ro" \
        -v "$secret_dir/backup_minio_secret_key:/run/secrets/gitea_backup_minio_secret_key:ro" \
        -v "$secret_dir/inventory_minio_access_key:/run/secrets/gitea_inventory_minio_access_key:ro" \
        -v "$secret_dir/inventory_minio_secret_key:/run/secrets/gitea_inventory_minio_secret_key:ro" \
        -v "$backup_script:/usr/local/bin/gitea-backup:ro" \
        --entrypoint /bin/sh \
        "$operation_image" /usr/local/bin/gitea-backup
}

assert_backup_rejected() {
    rejected_set_id="$1"
    if run_backup_set "$rejected_set_id"; then
        printf 'Gitea backup replaced immutable backup set: %s\n' "$rejected_set_id" >&2
        exit 1
    fi
}

backup_set_id="gitea-e2e-$run_id"
bad_set_id="${backup_set_id}-unknown"
checksum_set_id="${backup_set_id}-checksum"
traversal_set_id="${backup_set_id}-traversal"
incomplete_set_id="${backup_set_id}-incomplete"
unsafe_archive_set_id="${backup_set_id}-unsafe-archive"
run_backup_set "$backup_set_id"
run_backup_set "$bad_set_id"
run_backup_set "$checksum_set_id"
run_backup_set "$traversal_set_id"
run_backup_set "$incomplete_set_id"
docker run --rm --mount "type=volume,source=$gitea_volume,target=/data" alpine:3.20 \
    sh -ec 'mkfifo /data/git/repositories/unsafe-archive-entry'
run_backup_set "$unsafe_archive_set_id"
docker run --rm --mount "type=volume,source=$gitea_volume,target=/data" alpine:3.20 \
    sh -ec 'rm -f /data/git/repositories/unsafe-archive-entry'
assert_backup_rejected "$backup_set_id"

stage=checking_iam_boundaries
docker run --rm --network "$network" \
    -e EXPECTED_LFS_OBJECT_KEY="$lfs_object_key" \
    --entrypoint /bin/sh "$rc_image" -ec '
        rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
        rc stat "root/gitea/$EXPECTED_LFS_OBJECT_KEY" >/dev/null
    '
docker run --rm --network "$network" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    -e EXPECTED_LFS_OBJECT_KEY="$lfs_object_key" \
    --entrypoint /bin/sh curlimages/curl:8.12.1 -ec '
        inventory_key=$(cat /run/secrets/inventory_minio_access_key)
        inventory_secret=$(cat /run/secrets/inventory_minio_secret_key)
        lfs_verify_key=$(cat /run/secrets/lfs_verify_minio_access_key)
        lfs_verify_secret=$(cat /run/secrets/lfs_verify_minio_secret_key)
        curl -fsS --aws-sigv4 "aws:amz:us-east-1:s3" \
            --user "$inventory_key:$inventory_secret" \
            "http://s3:9000/gitea?versions&max-keys=1" >/dev/null
        status=$(curl -sS -o /dev/null -w "%{http_code}" -I \
            --aws-sigv4 "aws:amz:us-east-1:s3" \
            --user "$lfs_verify_key:$lfs_verify_secret" \
            "http://s3:9000/gitea/$EXPECTED_LFS_OBJECT_KEY")
        if [ "$status" != 200 ]; then
            printf "Gitea LFS verifier HEAD returned HTTP %s\n" "$status" >&2
            exit 1
        fi
    '
docker run --rm --network "$network" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    --entrypoint /bin/sh "$rc_image" -ec '
        backup_key=$(cat /run/secrets/backup_minio_access_key)
        backup_secret=$(cat /run/secrets/backup_minio_secret_key)
        inventory_key=$(cat /run/secrets/inventory_minio_access_key)
        inventory_secret=$(cat /run/secrets/inventory_minio_secret_key)
        restore_key=$(cat /run/secrets/restore_minio_access_key)
        restore_secret=$(cat /run/secrets/restore_minio_secret_key)
        lfs_verify_key=$(cat /run/secrets/lfs_verify_minio_access_key)
        lfs_verify_secret=$(cat /run/secrets/lfs_verify_minio_secret_key)
        rc alias set backup http://s3:9000 "$backup_key" "$backup_secret" >/dev/null
        rc alias set inventory http://s3:9000 "$inventory_key" "$inventory_secret" >/dev/null
        rc alias set restore http://s3:9000 "$restore_key" "$restore_secret" >/dev/null
        rc alias set lfs_verify http://s3:9000 "$lfs_verify_key" "$lfs_verify_secret" >/dev/null
        ! rc ls backup/gitea >/dev/null 2>&1
        ! rc ls restore/gitea >/dev/null 2>&1
        ! rc stat "inventory/gitea/'"$lfs_object_key"'" >/dev/null 2>&1
        ! rc cp /etc/hostname restore/gitea-backup/forbidden-write >/dev/null 2>&1
        ! rc stat lfs_verify/gitea/repo-archive/non-lfs-object >/dev/null 2>&1
        rc ls restore/gitea-backup/sets/ >/dev/null
    '

stage=destroying_database_and_repository_volume
docker exec "$postgres_container" psql -U Tenon -d gitea -v ON_ERROR_STOP=1 -c \
    'SET client_min_messages = warning; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION gitea;' >/dev/null
docker run --rm --mount "type=volume,source=$gitea_volume,target=/data" alpine:3.20 \
    sh -ec 'rm -rf /data/git/repositories /data/gitea/conf /data/ssh'

restore_set() {
    requested_restore_set="$1"
    docker run --rm \
        --network "$network" \
        --user 0:0 \
        --read-only \
        --tmpfs /tmp:rw,nosuid,noexec,size=268435456,mode=0700 \
        --security-opt no-new-privileges \
        --cap-drop ALL \
        --cap-add DAC_OVERRIDE \
        --cap-add FOWNER \
        --cap-add CHOWN \
        -e GITEA_RESTORE_SET_ID="$requested_restore_set" \
        -e GITEA_MAINTENANCE_LEASE_ID="$maintenance_lease_id" \
        -e GITEA_DB_HOST=postgres \
        -e GITEA_DB_PORT=5432 \
        -e GITEA_DB_NAME=gitea \
        -e GITEA_DB_USER=gitea \
        -e GITEA_RUSTFS_URL=http://s3:9000 \
        -v "$gitea_volume:/data" \
        -v "$maintenance_volume:/maintenance" \
        -v "$secret_dir/db_password:/run/secrets/gitea_db_password:ro" \
        -v "$secret_dir/restore_minio_access_key:/run/secrets/gitea_restore_minio_access_key:ro" \
        -v "$secret_dir/restore_minio_secret_key:/run/secrets/gitea_restore_minio_secret_key:ro" \
        -v "$secret_dir/inventory_minio_access_key:/run/secrets/gitea_inventory_minio_access_key:ro" \
        -v "$secret_dir/inventory_minio_secret_key:/run/secrets/gitea_inventory_minio_secret_key:ro" \
        -v "$secret_dir/lfs_verify_minio_access_key:/run/secrets/gitea_lfs_verify_minio_access_key:ro" \
        -v "$secret_dir/lfs_verify_minio_secret_key:/run/secrets/gitea_lfs_verify_minio_secret_key:ro" \
        -v "$restore_script:/usr/local/bin/gitea-restore:ro" \
        --entrypoint /bin/sh \
        "$operation_image" /usr/local/bin/gitea-restore
}

assert_restore_rejected() {
    rejected_set_id="$1"
    if restore_set "$rejected_set_id"; then
        printf 'Gitea restore accepted invalid backup set: %s\n' "$rejected_set_id" >&2
        exit 1
    fi
}

stage=rejecting_unknown_backup_artifact
printf x > "$tmp_dir/unexpected.txt"
docker run --rm --network "$network" \
    --mount "type=bind,source=$tmp_dir,target=/work,readonly" \
    --entrypoint /bin/sh "$rc_image" -ec '
        rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
        rc cp /work/unexpected.txt "root/gitea-backup/sets/'"$bad_set_id"'/unexpected.txt" >/dev/null
    '
assert_restore_rejected "$bad_set_id"

stage=rejecting_checksum_mismatch
docker run --rm --network "$network" --entrypoint /bin/sh "$rc_image" -ec '
        rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
        printf x | rc pipe "root/gitea-backup/sets/'"$checksum_set_id"'/database.dump" >/dev/null
    '
assert_restore_rejected "$checksum_set_id"

stage=rejecting_path_traversal_manifest
docker run --rm --network "$network" \
    -e E2E_TRAVERSAL_SET_ID="$traversal_set_id" \
    --entrypoint /bin/sh "$operation_image" -ec '
        export RC_CONFIG_DIR=/tmp/rc
        mkdir -p "$MC_CONFIG_DIR"
        rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
        rc cp "root/gitea-backup/sets/$E2E_TRAVERSAL_SET_ID/manifest.json" /tmp/manifest.json >/dev/null
        python3 - /tmp/manifest.json /tmp/manifest-updated.json <<'"'"'PY'"'"'
import json
import sys

source_path, destination_path = sys.argv[1:]
with open(source_path, encoding="utf-8") as source:
    manifest = json.load(source)
for artifact in manifest["artifacts"]:
    if artifact["name"] == "database.dump":
        artifact["name"] = "../database.dump"
        break
else:
    raise SystemExit("database dump entry is missing")
with open(destination_path, "w", encoding="utf-8") as destination:
    json.dump(manifest, destination, sort_keys=True, separators=(",", ":"))
PY
        rc cp /tmp/manifest-updated.json "root/gitea-backup/sets/$E2E_TRAVERSAL_SET_ID/manifest.json" >/dev/null
    '
assert_restore_rejected "$traversal_set_id"

stage=rejecting_incomplete_backup_set
docker run --rm --network "$network" --entrypoint /bin/sh "$rc_image" -ec '
    rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
    rc rm "root/gitea-backup/sets/'"$incomplete_set_id"'/database.dump" >/dev/null
    '
assert_restore_rejected "$incomplete_set_id"

stage=rejecting_unsafe_archive_member
assert_restore_rejected "$unsafe_archive_set_id"

stage=rejecting_live_s3_version_drift
printf drift > "$tmp_dir/live-s3-drift.txt"
docker run --rm --network "$network" \
    --mount "type=bind,source=$tmp_dir,target=/work,readonly" \
    --entrypoint /bin/sh "$rc_image" -ec '
        rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
        rc cp /work/live-s3-drift.txt root/gitea/restore-inventory-drift.txt >/dev/null
    '
assert_restore_rejected "$backup_set_id"
docker run --rm --network "$network" --entrypoint /bin/sh "$rc_image" -ec '
    rc alias set root http://s3:9000 Tenon Tenon123456 >/dev/null
    rc rm --force --versions root/gitea/restore-inventory-drift.txt >/dev/null
    '

stage=restoring_backup_set
restore_set "$backup_set_id"

stage=releasing_verified_maintenance_lease
docker run --rm \
    --mount "type=volume,source=$maintenance_volume,target=/maintenance" \
    -e GITEA_MAINTENANCE_LEASE_ID="$maintenance_lease_id" \
    alpine:3.20 sh -ec '
        grep -F "\"lease_id\":\"$GITEA_MAINTENANCE_LEASE_ID\"" /maintenance/lease.json >/dev/null
        grep -F "\"state\":\"restore_verified\"" /maintenance/lease.json >/dev/null
        rm -f /maintenance/lease.json
    '

stage=starting_restored_gitea
start_gitea
stage=verifying_git_lfs_after_restore
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    --mount "type=bind,source=$e2e_helpers,target=/opt/e2e,readonly" \
    -e HOME=/workspace \
    -e E2E_GITEA_USERNAME="$admin_username" \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    -e E2E_EXPECTED_SHA="$fixture_sha" \
    -e E2E_EXPECTED_LFS_OID="$fixture_lfs_oid" \
    "$git_client_image" -ec '
        git config --global credential.helper /opt/e2e/gitea-git-credential-fixture.sh
        git config --global credential.useHttpPath true
        git config --global credential.interactive never
        git clone "http://gitea:3000/$E2E_GITEA_USERNAME/$E2E_REPOSITORY_NAME.git" /workspace/restored
        cd /workspace/restored
        git lfs pull
        git fsck --no-dangling
        test "$(git rev-parse HEAD)" = "$E2E_EXPECTED_SHA"
        actual_lfs_oid=$(sha256sum fixture.bin | awk "{print \$1}")
        test "$actual_lfs_oid" = "$E2E_EXPECTED_LFS_OID"
    '

unset admin_password admin_token
printf 'Gitea backup/restore E2E verification: ok (backup set %s, Git SHA %s, LFS OID %s)\n' \
    "$backup_set_id" "$fixture_sha" "$fixture_lfs_oid"
