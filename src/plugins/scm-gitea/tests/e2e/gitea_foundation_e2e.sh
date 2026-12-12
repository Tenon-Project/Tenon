#!/bin/sh
set -eu

repository_root=$(CDPATH= cd -- "$(dirname "$0")/../../../.." && pwd)
e2e_helpers="$repository_root/plugins/scm-gitea/tests/e2e"
git_client_image=${SM_CODE_SERVER_E2E_IMAGE:-tenon-code-server:e2e-current}
git_client_base_image=${SM_CODE_SERVER_E2E_BASE_IMAGE:-codercom/code-server:4.128.0@sha256:bd4a3a022ff016954bf9ae6ea0bce6c7eef96a69da4d2fe34552638f32d4820c}
nginx_image=${WORKSPACE_RUNTIME_NGINX_E2E_IMAGE:-nginx@sha256:4a73073bd557c65b759505da037898b61f1be6cbcc3c2c3aeac22d2a470c1752}
gitea_image=${GITEA_IMAGE:-gitea/gitea:1.26.4}
rustfs_image=${RUSTFS_IMAGE:-rustfs/rustfs:1.0.4@sha256:ed9210d6411d77ffceb70d94b964a3cb7d225983368bc25bebe01e995293dcc2}
rc_image=${RUSTFS_RC_IMAGE:-rustfs/rc:v0.1.37@sha256:7e93fd410a8fe51514f89373e093392c92095b98dc6140335fcfe956810c4c80}
run_id="$$-$(date +%s)"
network="sm-gitea-e2e-$run_id"
postgres_container="$network-postgres"
rustfs_container="$network-rustfs"
gitea_container="$network-gitea"
nginx_container="$network-nginx"
workspace_volume="$network-workspace"
package_upload_container="$network-package-upload"
tmp_dir=$(mktemp -d "/tmp/$network.XXXXXX")
secret_dir="$tmp_dir/secrets"
stage=initializing

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        printf 'Gitea foundation E2E failed with status %s during %s; container logs follow.\n' "$status" "$stage" >&2
        docker logs "$gitea_container" >&2 2>/dev/null || true
        docker logs "$rustfs_container" >&2 2>/dev/null || true
    fi
    docker rm -fv "$package_upload_container" "$nginx_container" "$gitea_container" "$rustfs_container" "$postgres_container" >/dev/null 2>&1 || true
    docker volume rm -f "$workspace_volume" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    chmod 0700 "$secret_dir" >/dev/null 2>&1 || true
    # Gitea and curl fixtures can create root-owned files in the bind-mounted
    # temporary secret directory. Remove only this mktemp-created directory
    # through a constrained helper so test credentials never remain on host.
    docker run --rm \
        --network none \
        --read-only \
        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1048576 \
        --security-opt no-new-privileges \
        --cap-drop ALL \
        --cap-add DAC_OVERRIDE \
        --cap-add FOWNER \
        --user 0:0 \
        --mount "type=bind,source=$tmp_dir,target=/cleanup" \
        --entrypoint /bin/sh \
        "$git_client_image" -ec 'rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?*' >/dev/null 2>&1 || true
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

"$repository_root/plugins/scm-gitea/scripts/generate_gitea_secrets.sh" "$secret_dir" >/dev/null
docker network create "$network" >/dev/null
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
    --name "$rustfs_container" \
    --network "$network" \
    --network-alias s3 \
    -e RUSTFS_VOLUMES=/data \
    -e RUSTFS_ADDRESS=0.0.0.0:9000 \
    -e RUSTFS_ACCESS_KEY=Tenon \
    -e RUSTFS_SECRET_KEY=Tenon123456 \
    "$rustfs_image" >/dev/null

run_db_init() {
    docker run --rm \
        --network "$network" \
        -e POSTGRES_HOST=postgres \
        -e POSTGRES_USER=Tenon \
        -e POSTGRES_PASSWORD=tenon-e2e \
        -e POSTGRES_DB=sm_sys_data \
        -v "$secret_dir/db_password:/run/secrets/gitea_db_password:ro" \
        -v "$repository_root/plugins/scm-gitea/deploy/gitea/init-db.sh:/opt/tenon/gitea/init-db.sh:ro" \
        postgres:13-alpine /bin/sh /opt/tenon/gitea/init-db.sh
}

run_storage_init() {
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
}

# 两次执行用于验证初始化脚本的幂等性。
run_db_init
run_db_init
run_storage_init
run_storage_init

docker exec "$postgres_container" psql -U Tenon -d sm_sys_data -tAc \
    "SELECT 1 FROM pg_database WHERE datname = 'gitea'" | grep -qx 1

# Docker Compose 会把 file-backed secret 以容器可读的只读文件挂载；这里模拟该权限。
chmod 0444 "$secret_dir/secret_key" "$secret_dir/internal_token" \
    "$secret_dir/lfs_jwt_secret" "$secret_dir/oauth2_jwt_secret"
mkdir -p "$tmp_dir/gitea-data"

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
    -v "$tmp_dir/gitea-data:/data" \
    --entrypoint /usr/local/bin/tenon-gitea-entrypoint \
    "$gitea_image" /usr/bin/s6-svscan /etc/s6 >/dev/null

health_body=
attempt=0
until health_body=$(docker exec "$gitea_container" wget -q -O - http://localhost:3000/api/healthz 2>/dev/null); do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 90 ]; then
        docker logs "$gitea_container" >&2
        exit 1
    fi
    sleep 2
done
printf '%s' "$health_body" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"pass"'

nginx_ssh_config="$tmp_dir/nginx-ssh.conf"
cat > "$nginx_ssh_config" <<'EOF'
events {}
stream {
    upstream gitea_ssh {
        server gitea:22;
    }
    server {
        listen 2222;
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
        proxy_socket_keepalive on;
        proxy_pass gitea_ssh;
    }
}
EOF
docker run -d \
    --name "$nginx_container" \
    --network "$network" \
    --network-alias git-ssh \
    --mount "type=bind,source=$nginx_ssh_config,target=/etc/nginx/nginx.conf,readonly" \
    "$nginx_image" >/dev/null
docker exec "$nginx_container" nginx -t >/dev/null

config="$tmp_dir/gitea-data/gitea/conf/app.ini"
grep -q '^STORAGE_TYPE = minio$' "$config"
grep -q '^MINIO_ENDPOINT = s3:9000$' "$config"
if grep -q '^\[storage\.minio\]$' "$config"; then
    printf 'unexpected named storage section in generated app.ini\n' >&2
    exit 1
fi
# Gitea 1.26.4 不认 oauth2/LFS JWT 的 `*_URI` 为“已设置”：运行时会生成明文秘钥
# 并回写 app.ini，与 URI 键冲突触发 loadSecret fatal。入口脚本改为从 Secret 文件
# 读值写明文；这里反向校验回写后值仍是入口提供的密钥（未被 Gitea 重新生成）。
lfs_jwt_secret_value=$(cat "$secret_dir/lfs_jwt_secret")
oauth2_jwt_secret_value=$(cat "$secret_dir/oauth2_jwt_secret")
if [ "$(grep '^LFS_JWT_SECRET = ' "$config" || true)" != "LFS_JWT_SECRET = $lfs_jwt_secret_value" ]; then
    printf 'Gitea rewrote or lost the entrypoint-provided LFS JWT secret in app.ini\n' >&2
    exit 1
fi
if [ "$(grep '^JWT_SECRET = ' "$config" || true)" != "JWT_SECRET = $oauth2_jwt_secret_value" ]; then
    printf 'Gitea rewrote or lost the entrypoint-provided oauth2 JWT secret in app.ini\n' >&2
    exit 1
fi
if grep -Eq '^(LFS_JWT_SECRET_URI|JWT_SECRET_URI) = ' "$config"; then
    printf 'stale JWT secret URI key remains in generated app.ini\n' >&2
    exit 1
fi
docker logs "$gitea_container" 2>&1 | grep -q 'Creating Minio storage at s3:9000:gitea'

# 验证 Gitea 1.26.4 的真实 Provider bootstrap 协议：Token 管理使用 Basic Auth，
# 管理 API 使用短暂 bootstrap PAT，最终服务 PAT 在删除临时管理员后仍可用。
bootstrap_username=sm-bootstrap-admin
bootstrap_password=tenon-bootstrap-e2e-password-48
service_username=sm-scm-service
service_password=tenon-service-e2e-password-48
member_username=sm-branch-member
member_password=tenon-branch-member-e2e-password-48
docker exec --user git "$gitea_container" gitea admin user create \
    --username "$bootstrap_username" \
    --email "$bootstrap_username@users.invalid" \
    --password "$bootstrap_password" \
    --admin \
    --must-change-password=false >/dev/null

bootstrap_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -u "$bootstrap_username:$bootstrap_password" \
    -H 'Content-Type: application/json' \
    --data '{"name":"sm-bootstrap-e2e","scopes":["all"]}' \
    "http://gitea:3000/api/v1/users/$bootstrap_username/tokens")
bootstrap_token=$(printf '%s' "$bootstrap_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["id"] > 0; print(value["sha1"])')
bootstrap_token_id=$(printf '%s' "$bootstrap_response" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["id"])')

docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $bootstrap_token" \
    -H 'Content-Type: application/json' \
    --data "{\"username\":\"$service_username\",\"email\":\"$service_username@users.invalid\",\"password\":\"$service_password\",\"must_change_password\":false,\"send_notify\":false,\"restricted\":false,\"visibility\":\"private\"}" \
    http://gitea:3000/api/v1/admin/users >/dev/null
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X PATCH -H "Authorization: token $bootstrap_token" \
    -H 'Content-Type: application/json' \
    --data "{\"source_id\":0,\"login_name\":\"$service_username\",\"email\":\"$service_username@users.invalid\",\"password\":\"$service_password\",\"must_change_password\":false,\"active\":true,\"admin\":true,\"allow_git_hook\":false,\"allow_import_local\":false,\"prohibit_login\":false,\"allow_create_organization\":true,\"restricted\":false,\"visibility\":\"private\"}" \
    "http://gitea:3000/api/v1/admin/users/$service_username" >/dev/null

service_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -u "$service_username:$service_password" \
    -H 'Content-Type: application/json' \
    --data '{"name":"tenon-provider","scopes":["all"]}' \
    "http://gitea:3000/api/v1/users/$service_username/tokens")
service_token=$(printf '%s' "$service_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["id"] > 0; print(value["sha1"])')

docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X DELETE -u "$bootstrap_username:$bootstrap_password" \
    "http://gitea:3000/api/v1/users/$bootstrap_username/tokens/$bootstrap_token_id" >/dev/null
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X DELETE -H "Authorization: token $service_token" \
    "http://gitea:3000/api/v1/admin/users/$bootstrap_username" >/dev/null

bootstrap_status=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: token $service_token" \
    "http://gitea:3000/api/v1/users/$bootstrap_username")
[ "$bootstrap_status" = 404 ]
service_identity=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    http://gitea:3000/api/v1/user)
printf '%s' "$service_identity" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["login"] == "sm-scm-service"; assert value["is_admin"] is True'

# 在同一个 PostgreSQL + S3存储 + Gitea 实例上执行真实 Git/LFS 协议，避免
# “Gitea 能启动”和“LFS 能 push”两个割裂测试推断对象已经进入 S3存储。
repo_name="s3-lfs-e2e-$run_id"
repository_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data "{\"name\":\"$repo_name\",\"private\":true,\"default_branch\":\"main\"}" \
    http://gitea:3000/api/v1/user/repos)
printf '%s' "$repository_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["owner"]["login"] == "sm-scm-service"; assert value["private"] is True'
deploy_key_reject_repo="deploy-key-reject-$run_id"
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data "{\"name\":\"$deploy_key_reject_repo\",\"private\":true,\"default_branch\":\"main\"}" \
    http://gitea:3000/api/v1/user/repos >/dev/null

docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data "{\"username\":\"$member_username\",\"email\":\"$member_username@users.invalid\",\"password\":\"$member_password\",\"must_change_password\":false,\"send_notify\":false,\"restricted\":false,\"visibility\":\"private\"}" \
    http://gitea:3000/api/v1/admin/users >/dev/null
member_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -u "$member_username:$member_password" \
    -H 'Content-Type: application/json' \
    --data '{"name":"branch-protection-e2e","scopes":["all"]}' \
    "http://gitea:3000/api/v1/users/$member_username/tokens")
member_token=$(printf '%s' "$member_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["id"] > 0; print(value["sha1"])')
member_token_id=$(printf '%s' "$member_response" | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["id"])')

stage=creating_non_lfs_objects
object_fixture_dir="$tmp_dir/gitea-object-fixtures"
mkdir -p "$object_fixture_dir"
printf 'Gitea issue attachment object\n' > "$object_fixture_dir/issue-attachment.txt"
dd if=/dev/urandom of="$object_fixture_dir/generic-package.bin" bs=1024 count=16 status=none
attachment_sha256=$(sha256sum "$object_fixture_dir/issue-attachment.txt" | awk '{print $1}')
package_sha256=$(sha256sum "$object_fixture_dir/generic-package.bin" | awk '{print $1}')

issue_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
        --data '{"title":"S3 object storage coverage","body":"R10 fixture"}' \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/issues")
issue_index=$(printf '%s' "$issue_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["number"] > 0; print(value["number"])')
attachment_response=$(docker run --rm \
    --network "$network" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures,readonly" \
    curlimages/curl:8.12.1 \
    -fsS -X POST -H "Authorization: token $service_token" \
    -F 'attachment=@/fixtures/issue-attachment.txt;type=text/plain' \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/issues/$issue_index/assets")
printf '%s' "$attachment_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["uuid"]; assert value["size"] == 30'

package_url="http://gitea:3000/api/packages/$service_username/generic/r10-package/1.0.0/generic-package.bin"
docker run --rm \
    --network "$network" \
    --user "$(id -u):$(id -g)" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures" \
    curlimages/curl:8.12.1 \
    -fsS -u "$service_username:$service_token" \
    --upload-file /fixtures/generic-package.bin \
    "$package_url"
docker run --rm \
    --network "$network" \
    --user "$(id -u):$(id -g)" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures" \
    curlimages/curl:8.12.1 \
    -fsS -u "$service_username:$service_token" \
    -o /fixtures/generic-package-download.bin \
    "$package_url"
cmp "$object_fixture_dir/generic-package.bin" "$object_fixture_dir/generic-package-download.bin"

printf '%s\n' "$service_token" > "$secret_dir/gitea-token"
printf '%s\n' "$member_token" > "$secret_dir/gitea-member-token"
chmod 0444 "$secret_dir/gitea-token"
chmod 0444 "$secret_dir/gitea-member-token"
chmod 0555 "$secret_dir"

coder_uid=$(docker run --rm --entrypoint id "$git_client_image" -u)
coder_gid=$(docker run --rm --entrypoint id "$git_client_image" -g)
case "$coder_uid:$coder_gid" in
    *[!0-9:]*|:|*:)
        printf 'Gitea foundation E2E: invalid code-server client identity\n' >&2
        exit 1
        ;;
esac

docker run --rm \
    --user 0 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    "$git_client_image" -ec \
    "mkdir -p /workspace/home/.ssh /workspace/project /workspace/clone-check /workspace/ssh-clone /workspace/member-project && chown -R $coder_uid:$coder_gid /workspace"

docker run --rm \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=16777216 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/home \
    "$gitea_image" -ec '
        ssh-keygen -q -t ed25519 -N "" -f /workspace/home/.ssh/id_ed25519
        chmod 0700 /workspace/home/.ssh
        chmod 0600 /workspace/home/.ssh/id_ed25519
    '
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    --entrypoint sh \
    "$gitea_image" -ec '
        known_hosts=/workspace/home/.ssh/known_hosts
        attempt=0
        until ssh-keyscan -p 2222 git-ssh > "$known_hosts" 2>/dev/null; do
            attempt=$((attempt + 1))
            if [ "$attempt" -ge 30 ]; then
                echo "Gitea SSH endpoint did not become ready" >&2
                exit 1
            fi
            sleep 1
        done
        chmod 0600 "$known_hosts"
    '
ssh_public_key=$(docker run --rm \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/home/.ssh/id_ed25519.pub')
deploy_key_payload=$(python3 -c \
    'import json,sys; print(json.dumps({"title":"gitea-nginx-ssh-e2e","key":sys.argv[1],"read_only":False}))' \
    "$ssh_public_key")
deploy_key_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data "$deploy_key_payload" \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/keys")
deploy_key_id=$(printf '%s' "$deploy_key_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["id"] > 0; assert value["read_only"] is False; print(value["id"])')

docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --pids-limit 128 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    --mount "type=bind,source=$e2e_helpers,target=/opt/e2e,readonly" \
    -e HOME=/workspace/home \
    -e GIT_CONFIG_GLOBAL=/workspace/gitconfig \
    -e E2E_GITEA_USERNAME=sm-scm-service \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    -e E2E_DEPLOY_KEY_REJECT_REPOSITORY="$deploy_key_reject_repo" \
    "$git_client_image" -ec '
        git config --global credential.helper /opt/e2e/gitea-git-credential-fixture.sh
        git config --global credential.useHttpPath true
        git config --global credential.interactive never
        cd /workspace/project
        git init -b main
        git config user.name "Gitea S3 E2E"
        git config user.email gitea-s3-e2e@example.test
        git lfs install --local
        printf "# Gitea S3 LFS E2E\n" > README.md
        git remote add origin "http://gitea:3000/sm-scm-service/$E2E_REPOSITORY_NAME.git"
        git add README.md
        git commit -m initial
        git push -u origin main
        git lfs track "*.bin"
        dd if=/dev/urandom of=model.bin bs=1024 count=32 status=none
        sha256sum model.bin | awk "{print \$1}" > /workspace/lfs-oid
        git add .gitattributes model.bin
        git commit -m lfs-object
        git push origin main
        git clone "http://gitea:3000/sm-scm-service/$E2E_REPOSITORY_NAME.git" /workspace/clone-check/repository
        cd /workspace/clone-check/repository
        git lfs pull
        test "$(wc -c < model.bin)" -eq 32768
        test "$(sha256sum model.bin | awk "{print \$1}")" = "$(cat /workspace/lfs-oid)"
        git lfs ls-files | grep -F model.bin

        ssh_key=/workspace/home/.ssh/id_ed25519
        known_hosts=/workspace/home/.ssh/known_hosts
        test -s "$known_hosts"
        ssh_command="ssh -i $ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$known_hosts -o StrictHostKeyChecking=yes"
        cd /workspace/project
        printf "nginx stream ssh\n" > ssh.txt
        git add ssh.txt
        git commit -m ssh-stream
        git remote set-url origin "ssh://git@git-ssh:2222/sm-scm-service/$E2E_REPOSITORY_NAME.git"
        GIT_SSH_COMMAND="$ssh_command" git push origin main
        GIT_SSH_COMMAND="$ssh_command" git clone \
            "ssh://git@git-ssh:2222/sm-scm-service/$E2E_REPOSITORY_NAME.git" \
            /workspace/ssh-clone/repository
        test -f /workspace/ssh-clone/repository/ssh.txt
        test "$(cat /workspace/ssh-clone/repository/ssh.txt)" = "nginx stream ssh"
        test "$(wc -c < /workspace/ssh-clone/repository/model.bin)" -eq 32768
        if GIT_SSH_COMMAND="$ssh_command" git ls-remote \
            "ssh://git@git-ssh:2222/sm-scm-service/$E2E_DEPLOY_KEY_REJECT_REPOSITORY.git" \
            >/workspace/deploy-key-cross-repository.log 2>&1; then
            echo "repository deploy key unexpectedly accessed another private repository" >&2
            exit 1
        fi
        grep -Eiq "(not found|not exist|not authorized|permission denied|publickey)" \
            /workspace/deploy-key-cross-repository.log
        test "$(id -u)" != 0
    '

stage=protecting_main_branch
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X PUT -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data '{"permission":"write"}' \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/collaborators/$member_username" >/dev/null
branch_protection_response=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    -H 'Content-Type: application/json' \
    --data '{"branch_name":"main","enable_push":true,"enable_push_whitelist":false,"enable_force_push":false,"enable_force_push_allowlist":false,"enable_status_check":false,"required_approvals":0}' \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/branch_protections")
printf '%s' "$branch_protection_response" | python3 -c \
    'import json,sys; value=json.load(sys.stdin); assert value["branch_name"] == "main"; assert value["enable_push"] is True; assert value["enable_force_push"] is False'

docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --pids-limit 128 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/member-project/home \
    -e GIT_CONFIG_GLOBAL=/workspace/member-project/gitconfig \
    -e E2E_GITEA_USERNAME="$member_username" \
    -e E2E_GITEA_TOKEN="$member_token" \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        mkdir -p "$HOME"
        git config --global credential.helper "!f() { printf '\''username=%s\\npassword=%s\\n\\n'\'' \"\$E2E_GITEA_USERNAME\" \"\$E2E_GITEA_TOKEN\"; }; f"
        git config --global credential.useHttpPath true
        git config --global credential.interactive never
        git clone "http://gitea:3000/sm-scm-service/$E2E_REPOSITORY_NAME.git" /workspace/member-project/repository
        cd /workspace/member-project/repository
        git config user.name "Gitea Protected Branch Member"
        git config user.email gitea-protected-member@example.test
        printf "ordinary member push\\n" > member-write.txt
        git add member-write.txt
        git commit -m member-write
        git push origin main
        git reset --hard HEAD~1
        if git push --force origin main >/workspace/member-project/force-push.log 2>&1; then
            echo "protected branch unexpectedly accepted a member force push" >&2
            exit 1
        fi
        grep -Eiq "(protected|deny|force|hook declined)" /workspace/member-project/force-push.log
    '

stage=revoking_member_pat
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X DELETE -u "$member_username:$member_password" \
    "http://gitea:3000/api/v1/users/$member_username/tokens/$member_token_id" >/dev/null
member_token_status=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: token $member_token" \
    http://gitea:3000/api/v1/user)
[ "$member_token_status" = 401 ]
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=16777216 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/member-project/home \
    -e GIT_CONFIG_GLOBAL=/workspace/member-project/gitconfig \
    -e E2E_GITEA_USERNAME="$member_username" \
    -e E2E_GITEA_TOKEN="$member_token" \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        git config --global credential.helper "!f() { printf '\''username=%s\\npassword=%s\\n\\n'\'' \"\$E2E_GITEA_USERNAME\" \"\$E2E_GITEA_TOKEN\"; }; f"
        git config --global credential.useHttpPath true
        git config --global credential.interactive never
        if git ls-remote "http://gitea:3000/sm-scm-service/$E2E_REPOSITORY_NAME.git" \
            >/workspace/member-project/revoked-pat.log 2>&1; then
            echo "revoked member PAT unexpectedly accessed the repository" >&2
            exit 1
        fi
        grep -Eiq "(authentication failed|authentication required|not authorized|http.*401|http.*403)" \
            /workspace/member-project/revoked-pat.log
    '

stage=downloading_repository_archive
archive_url="http://gitea:3000/api/v1/repos/$service_username/$repo_name/archive/main.zip"
docker run --rm \
    --network "$network" \
    --user "$(id -u):$(id -g)" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures" \
    curlimages/curl:8.12.1 \
    -fsSL --retry 5 --retry-delay 1 -H "Authorization: token $service_token" \
    -o /fixtures/repository-main.zip \
    "$archive_url"
python3 - "$object_fixture_dir/repository-main.zip" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    assert any(name.endswith("README.md") for name in archive.namelist())
PY

stage=reading_lfs_oid
lfs_oid=$(docker run --rm \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/lfs-oid')
case "$lfs_oid" in
    *[!0-9a-f]*|'')
        printf 'Gitea foundation E2E: invalid LFS OID\n' >&2
        exit 1
        ;;
esac
[ "${#lfs_oid}" -eq 64 ]

stage=checking_repository_volume
repository_path="$tmp_dir/gitea-data/git/repositories/sm-scm-service/$repo_name.git"
if [ ! -d "$repository_path" ]; then
    printf 'Gitea foundation E2E: bare repository missing at %s\n' "$repository_path" >&2
    find "$tmp_dir/gitea-data/git/repositories" -maxdepth 3 -type d -print >&2 2>/dev/null || true
    exit 1
fi

stage=checking_s3_lfs_object
lfs_object=$(docker run --rm \
    --network "$network" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    -e EXPECTED_LFS_OID="$lfs_oid" \
    --entrypoint /bin/sh "$rc_image" -ec '
        access_key=$(cat /run/secrets/minio_access_key)
        secret_key=$(cat /run/secrets/minio_secret_key)
        rc alias set runtime http://s3:9000 "$access_key" "$secret_key" >/dev/null
        first=${EXPECTED_LFS_OID%${EXPECTED_LFS_OID#??}}
        remainder=${EXPECTED_LFS_OID#??}
        second=${remainder%${remainder#??}}
        tail=${remainder#??}
        object_path="runtime/gitea/lfs/$first/$second/$tail"
        object_bytes=$(rc cat "$object_path" | wc -c | tr -d " ")
        if [ "$object_bytes" -ne 32768 ]; then
            printf "Gitea foundation E2E: LFS object has %s bytes, expected 32768\n" "$object_bytes" >&2
            exit 1
        fi
        if rc ls runtime/gitea-backup >/dev/null 2>&1; then
            printf "Gitea runtime S3 credential unexpectedly accessed backup bucket\n" >&2
            exit 1
        fi
        printf "%s\n" "$object_path"
    ')
first=${lfs_oid%${lfs_oid#??}}
remainder=${lfs_oid#??}
second=${remainder%${remainder#??}}
tail=${remainder#??}
expected_lfs_object="runtime/gitea/lfs/$first/$second/$tail"
if [ "$lfs_object" != "$expected_lfs_object" ]; then
    printf 'Gitea foundation E2E: S3 object path %s did not match %s\n' \
        "$lfs_object" "$expected_lfs_object" >&2
    exit 1
fi

stage=checking_s3_non_lfs_objects
docker run --rm \
    --network "$network" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    -e EXPECTED_ATTACHMENT_SHA256="$attachment_sha256" \
    -e EXPECTED_PACKAGE_SHA256="$package_sha256" \
    --entrypoint /bin/sh "$rc_image" -ec '
        access_key=$(cat /run/secrets/minio_access_key)
        secret_key=$(cat /run/secrets/minio_secret_key)
        rc alias set runtime http://s3:9000 "$access_key" "$secret_key" >/dev/null

        assert_one_object() {
            prefix="$1"
            expected_sha256="$2"
            object_key=$(rc --json find "runtime/gitea/$prefix" 2>/dev/null | \
                sed -n "s/.*\"key\": \"\\(.*\\)\",/\\1/p" || true)
            set -- $object_key
            if [ "$#" -ne 1 ]; then
                printf "Gitea foundation E2E: expected one %s object, found %s\\n" "$prefix" "$#" >&2
                rc find runtime/gitea >&2 || true
                exit 1
            fi
            object_path="runtime/gitea/$1"
            set -- $(rc cat "$object_path" | sha256sum)
            actual_sha256="$1"
            if [ "$actual_sha256" != "$expected_sha256" ]; then
                printf "Gitea foundation E2E: %s object checksum mismatch\\n" "$prefix" >&2
                exit 1
            fi
        }

        assert_one_object attachments "$EXPECTED_ATTACHMENT_SHA256"
        assert_one_object packages "$EXPECTED_PACKAGE_SHA256"
    '

list_package_objects() {
    output_path="$1"
    docker run --rm \
        --network "$network" \
        --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
        --entrypoint /bin/sh "$rc_image" -ec '
            access_key=$(cat /run/secrets/minio_access_key)
            secret_key=$(cat /run/secrets/minio_secret_key)
            rc alias set runtime http://s3:9000 "$access_key" "$secret_key" >/dev/null
            rc --json find runtime/gitea/packages | \
                sed -n "s/.*\"key\": \"\\(.*\\)\",/runtime\\/gitea\\/\\1/p"
        ' > "$output_path"
    LC_ALL=C sort -o "$output_path" "$output_path"
}

stage=checking_direct_s3_multipart_lifecycle
direct_multipart_key="packages/direct-multipart-$run_id.bin"
direct_multipart_part="$object_fixture_dir/direct-multipart-part.bin"
dd if=/dev/urandom of="$direct_multipart_part" bs=1024 count=16 status=none
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=16777216 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --mount "type=bind,source=$repository_root/tests/e2e/lib,target=/e2e,readonly" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures,readonly" \
    --entrypoint python3 \
    "$git_client_image" \
    /e2e/s3_multipart_lifecycle.py \
    --endpoint http://s3:9000 \
    --access-key-file /run/secrets/minio_access_key \
    --secret-key-file /run/secrets/minio_secret_key \
    --bucket gitea \
    --key "$direct_multipart_key" \
    --part-file /fixtures/direct-multipart-part.bin

stage=interrupting_generic_package_upload
package_objects_before="$tmp_dir/package-objects-before.txt"
package_objects_after_failure="$tmp_dir/package-objects-after-failure.txt"
package_objects_after_retry="$tmp_dir/package-objects-after-retry.txt"
package_failure_object="$tmp_dir/package-failure-object.txt"
package_retry_object="$tmp_dir/package-retry-object.txt"
list_package_objects "$package_objects_before"

interrupted_package_name="r10-interrupted-$run_id"
interrupted_package_url="http://gitea:3000/api/packages/$service_username/generic/$interrupted_package_name/1.0.0/interrupted-package.bin"
interrupted_package_file="$object_fixture_dir/interrupted-package.bin"
interrupted_package_download="$object_fixture_dir/interrupted-package-download.bin"
dd if=/dev/urandom of="$interrupted_package_file" bs=1048576 count=8 status=none
interrupted_package_sha256=$(sha256sum "$interrupted_package_file" | awk '{print $1}')

docker run --rm \
    --name "$package_upload_container" \
    --network "$network" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures,readonly" \
    curlimages/curl:8.12.1 \
    -fsS --connect-timeout 5 --max-time 60 --limit-rate 256K \
    -u "$service_username:$service_token" \
    --upload-file /fixtures/interrupted-package.bin \
    "$interrupted_package_url" > "$tmp_dir/interrupted-package-upload.log" 2>&1 &
package_upload_pid=$!
sleep 2
docker stop --time 15 "$rustfs_container" >/dev/null
if wait "$package_upload_pid"; then
    printf 'Gitea Generic Package upload unexpectedly succeeded while S3 storage was stopped\n' >&2
    cat "$tmp_dir/interrupted-package-upload.log" >&2
    exit 1
fi

stage=recovering_s3_for_generic_package_retry
docker start "$rustfs_container" >/dev/null
attempt=0
until docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS http://s3:9000/health >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 120 ]; then
        printf 'Gitea foundation E2E: S3 storage did not recover after interrupted Generic Package upload\n' >&2
        exit 1
    fi
    sleep 1
done

interrupted_package_status=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -sS -o /dev/null -w '%{http_code}' \
    -u "$service_username:$service_token" \
    "$interrupted_package_url")
[ "$interrupted_package_status" = 404 ]
sleep 5
interrupted_package_version_url="http://gitea:3000/api/v1/packages/$service_username/generic/$interrupted_package_name/1.0.0"
interrupted_package_record_status=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: token $service_token" \
    "$interrupted_package_version_url")
case "$interrupted_package_record_status" in
    404) ;;
    200)
        docker run --rm --network "$network" curlimages/curl:8.12.1 \
            -fsS -X DELETE \
            -H "Authorization: token $service_token" \
            "$interrupted_package_version_url" >/dev/null
        ;;
    *)
        printf 'Gitea foundation E2E: unexpected interrupted package record status %s\n' "$interrupted_package_record_status" >&2
        exit 1
        ;;
esac
interrupted_package_listing=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    "http://gitea:3000/api/v1/packages/$service_username?type=generic")
printf '%s' "$interrupted_package_listing" | \
    EXPECTED_PACKAGE_NAME="$interrupted_package_name" python3 -c '
import json
import os
import sys

packages = json.load(sys.stdin)
assert isinstance(packages, list)
assert all(package.get("name") != os.environ["EXPECTED_PACKAGE_NAME"] for package in packages)
'
list_package_objects "$package_objects_after_failure"
comm -13 "$package_objects_before" "$package_objects_after_failure" > "$package_failure_object"
[ "$(wc -l < "$package_failure_object" | tr -d ' ')" -eq 1 ]
failure_package_object=$(cat "$package_failure_object")
case "$failure_package_object" in
    runtime/gitea/packages/*) ;;
    *)
        printf 'Gitea foundation E2E: unexpected interrupted package object %s\n' "$failure_package_object" >&2
        exit 1
        ;;
esac

stage=retrying_generic_package_upload
docker run --rm \
    --network "$network" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures,readonly" \
    curlimages/curl:8.12.1 \
    -fsS -u "$service_username:$service_token" \
    --upload-file /fixtures/interrupted-package.bin \
    "$interrupted_package_url"
docker run --rm \
    --network "$network" \
    --user "$(id -u):$(id -g)" \
    --mount "type=bind,source=$object_fixture_dir,target=/fixtures" \
    curlimages/curl:8.12.1 \
    -fsS -u "$service_username:$service_token" \
    -o /fixtures/interrupted-package-download.bin \
    "$interrupted_package_url"
cmp "$interrupted_package_file" "$interrupted_package_download"
[ "$(sha256sum "$interrupted_package_download" | awk '{print $1}')" = "$interrupted_package_sha256" ]
list_package_objects "$package_objects_after_retry"
comm -13 "$package_objects_before" "$package_objects_after_retry" > "$package_retry_object"
[ "$(wc -l < "$package_retry_object" | tr -d ' ')" -eq 1 ]
cmp "$package_failure_object" "$package_retry_object"
retry_package_object=$(cat "$package_retry_object")
retry_package_sha256=$(docker run --rm \
    --network "$network" \
    --mount "type=bind,source=$secret_dir,target=/run/secrets,readonly" \
    -e PACKAGE_OBJECT="$retry_package_object" \
    --entrypoint /bin/sh "$rc_image" -ec '
        access_key=$(cat /run/secrets/minio_access_key)
        secret_key=$(cat /run/secrets/minio_secret_key)
        rc alias set runtime http://s3:9000 "$access_key" "$secret_key" >/dev/null
        set -- $(rc cat "$PACKAGE_OBJECT" | sha256sum)
        printf "%s\n" "$1"
    ')
[ "$retry_package_sha256" = "$interrupted_package_sha256" ]

stage=s3_outage_git_behavior
docker stop "$rustfs_container" >/dev/null
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --pids-limit 128 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/home \
    -e GIT_CONFIG_GLOBAL=/workspace/gitconfig \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        ssh_key=/workspace/home/.ssh/id_ed25519
        known_hosts=/workspace/home/.ssh/known_hosts
        ssh_command="ssh -i $ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$known_hosts -o StrictHostKeyChecking=yes"
        cd /workspace/project
        GIT_SSH_COMMAND="$ssh_command" git pull --ff-only origin main

        printf "ordinary Git remains available\n" > s3-down.txt
        git add s3-down.txt
        git commit -m s3-down-ordinary-git
        GIT_SSH_COMMAND="$ssh_command" git push origin main
        git rev-parse HEAD > /workspace/s3-down-plain-sha

        dd if=/dev/urandom of=s3-down.bin bs=1024 count=16 status=none
        sha256sum s3-down.bin | awk "{print \$1}" > /workspace/s3-down-lfs-oid
        git add s3-down.bin
        git commit -m s3-down-lfs
        git rev-parse HEAD > /workspace/s3-down-lfs-sha
        if GIT_SSH_COMMAND="$ssh_command" timeout -s TERM 45s \
            git push origin main >/workspace/s3-down-lfs-push.log 2>&1; then
            echo "LFS push unexpectedly succeeded while S3 storage was unavailable" >&2
            exit 1
        fi
        grep -Eiq "(lfs|object|storage|503|connection|refused|unavailable)" /workspace/s3-down-lfs-push.log
    '

plain_sha=$(docker run --rm \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/s3-down-plain-sha')
failed_lfs_sha=$(docker run --rm \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace,readonly" \
    "$git_client_image" -ec 'cat /workspace/s3-down-lfs-sha')
remote_sha=$(docker exec --user git "$gitea_container" git \
    --git-dir "/data/git/repositories/sm-scm-service/$repo_name.git" \
    rev-parse refs/heads/main)
[ "$remote_sha" = "$plain_sha" ]
[ "$remote_sha" != "$failed_lfs_sha" ]

stage=s3_recovery
docker start "$rustfs_container" >/dev/null
attempt=0
until docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS http://s3:9000/health >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
        printf 'Gitea foundation E2E: S3 storage did not recover\n' >&2
        exit 1
    fi
    sleep 1
done

docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --pids-limit 128 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/home \
    -e GIT_CONFIG_GLOBAL=/workspace/gitconfig \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        ssh_key=/workspace/home/.ssh/id_ed25519
        known_hosts=/workspace/home/.ssh/known_hosts
        ssh_command="ssh -i $ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$known_hosts -o StrictHostKeyChecking=yes"
        cd /workspace/project
        GIT_SSH_COMMAND="$ssh_command" git push origin main
        GIT_SSH_COMMAND="$ssh_command" git clone \
            "ssh://git@git-ssh:2222/sm-scm-service/$E2E_REPOSITORY_NAME.git" \
            /workspace/s3-recovery-clone
        test "$(wc -c < /workspace/s3-recovery-clone/s3-down.bin)" -eq 16384
        test "$(sha256sum /workspace/s3-recovery-clone/s3-down.bin | awk "{print \$1}")" = "$(cat /workspace/s3-down-lfs-oid)"
    '

stage=postgres_gitea_nginx_restart
docker restart "$postgres_container" >/dev/null
attempt=0
until docker exec "$postgres_container" pg_isready -U Tenon -d sm_sys_data >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
        printf 'Gitea foundation E2E: PostgreSQL did not recover\n' >&2
        exit 1
    fi
    sleep 1
done
docker restart "$gitea_container" >/dev/null
docker restart "$nginx_container" >/dev/null

attempt=0
until health_body=$(docker exec "$gitea_container" wget -q -O - http://localhost:3000/api/healthz 2>/dev/null); do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 90 ]; then
        printf 'Gitea foundation E2E: Gitea did not recover after restart\n' >&2
        exit 1
    fi
    sleep 1
done
printf '%s' "$health_body" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"pass"'

restart_head=$(docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -H "Authorization: token $service_token" \
    "http://gitea:3000/api/v1/repos/sm-scm-service/$repo_name/commits?limit=1" | \
    python3 -c 'import json,sys; value=json.load(sys.stdin); assert value; print(value[0]["sha"])')
[ "$restart_head" = "$failed_lfs_sha" ]

docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=67108864 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --pids-limit 128 \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/home \
    -e GIT_CONFIG_GLOBAL=/workspace/gitconfig \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        ssh_key=/workspace/home/.ssh/id_ed25519
        known_hosts=/workspace/home/.ssh/known_hosts
        ssh_command="ssh -i $ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$known_hosts -o StrictHostKeyChecking=yes"
        GIT_SSH_COMMAND="$ssh_command" git clone \
            "ssh://git@git-ssh:2222/sm-scm-service/$E2E_REPOSITORY_NAME.git" \
            /workspace/restart-clone
        test "$(git -C /workspace/restart-clone rev-parse HEAD)" = "$(cat /workspace/s3-down-lfs-sha)"
        test "$(wc -c < /workspace/restart-clone/model.bin)" -eq 32768
        test "$(wc -c < /workspace/restart-clone/s3-down.bin)" -eq 16384
    '

stage=revoking_deploy_key
docker run --rm --network "$network" curlimages/curl:8.12.1 \
    -fsS -X DELETE -H "Authorization: token $service_token" \
    "http://gitea:3000/api/v1/repos/$service_username/$repo_name/keys/$deploy_key_id" >/dev/null
docker run --rm \
    --network "$network" \
    --user "$coder_uid:$coder_gid" \
    --read-only \
    --tmpfs /tmp:rw,nosuid,noexec,size=16777216 \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --entrypoint sh \
    --mount "type=volume,source=$workspace_volume,target=/workspace" \
    -e HOME=/workspace/home \
    -e E2E_REPOSITORY_NAME="$repo_name" \
    "$git_client_image" -ec '
        ssh_key=/workspace/home/.ssh/id_ed25519
        known_hosts=/workspace/home/.ssh/known_hosts
        ssh_command="ssh -i $ssh_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$known_hosts -o StrictHostKeyChecking=yes"
        if GIT_SSH_COMMAND="$ssh_command" git ls-remote \
            "ssh://git@git-ssh:2222/sm-scm-service/$E2E_REPOSITORY_NAME.git" \
            >/workspace/deploy-key-revoked.log 2>&1; then
            echo "revoked deploy key unexpectedly accessed the repository" >&2
            exit 1
        fi
        grep -Eiq "(not found|not exist|not authorized|permission denied|publickey)" \
            /workspace/deploy-key-revoked.log
    '

unset bootstrap_password bootstrap_token service_password service_token member_password member_token

printf 'Gitea foundation E2E verification: ok (HTTP/LFS + Nginx SSH + S3 outage + PostgreSQL/Gitea/Nginx restart recovery, object %s)\n' "$lfs_oid"
