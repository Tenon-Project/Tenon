"""SCM Gitea 部署与存储基础设施静态契约。"""
from __future__ import annotations
from src.tests.plugin_modules import REPOSITORY_ROOT, plugin_paths_for

import json
from pathlib import Path

import yaml


ROOT = REPOSITORY_ROOT
# 内置插件源码位于 ``src/plugins/``；``ROOT`` 是仓库根，不能直接拼插件路径。
PLUGIN_ROOT = plugin_paths_for(__file__).root
GITEA_SECRET_NAMES = {
    "gitea_db_password",
    "gitea_secret_key",
    "gitea_internal_token",
    "gitea_lfs_jwt_secret",
    "gitea_oauth2_jwt_secret",
    "gitea_minio_access_key",
    "gitea_minio_secret_key",
    "gitea_backup_minio_access_key",
    "gitea_backup_minio_secret_key",
}
GITEA_RUNTIME_SECRET_NAMES = GITEA_SECRET_NAMES - {
    "gitea_backup_minio_access_key",
    "gitea_backup_minio_secret_key",
}


def test_background_services_include_gitea_dependencies_and_isolated_networks():
    """校验后台服务包含 Gitea 可选依赖并接入隔离网络。"""
    # Gitea 已退为纯代码后端：存储核算链路移除后，后台服务不再硬依赖它
    # （gitea 为可选依赖，缺失时插件注册 provider 失败但宿主照常启动）。
    expected_dependencies = {
        "django_app": {"condition": "service_healthy"},
        "gitea": {"condition": "service_started", "required": False},
    }
    expected_commands = {
        "worker": ["python", "manage.py", "run_worker"],
        "scheduler": ["python", "manage.py", "run_scheduler"],
    }

    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        services = _compose(filename)["services"]
        django_app = services["django_app"]
        for service_name, command in expected_commands.items():
            service = services[service_name]
            assert service["build"] == django_app["build"]
            assert service["image"] == django_app["image"]
            assert service["environment"] == django_app["environment"]
            assert service["volumes"] == django_app["volumes"]
            assert service["secrets"] == django_app["secrets"]
            assert service["command"] == command
            assert service["depends_on"] == expected_dependencies
            assert "ports" not in service
        assert services["worker"]["networks"] == [
            "backend", "gitea_control", "workspace_control",
        ]
        assert services["scheduler"]["networks"] == ["backend"]
        for service_name in ("django_app", "worker", "scheduler"):
            mounted_secrets = set(services[service_name].get("secrets", []))
        assert {
            "gitea_inventory_minio_access_key",
            "gitea_inventory_minio_secret_key",
        }.isdisjoint(mounted_secrets)


def test_django_readiness_waits_for_redis_and_checks_critical_dependencies():
    """校验 Django 就绪等待 Redis 健康并检查关键依赖。"""
    expected_redis_healthcheck = ["CMD", "redis-cli", "ping"]
    expected_django_healthcheck = (
        "import urllib.request; response = urllib.request.urlopen("
        "'http://127.0.0.1:8000/healthz', timeout=3); assert response.status == 200"
    )

    for filename in (
        "docker-compose.yml",
        "docker-compose.loongarch.yml",
        "docker-compose.dev.yml",
    ):
        services = _compose(filename)["services"]
        assert services["redis"]["healthcheck"]["test"] == expected_redis_healthcheck
        assert services["django_app"]["depends_on"]["redis"] == {
            "condition": "service_healthy"
        }
        assert services["django_app"]["healthcheck"]["test"][-1] == (
            expected_django_healthcheck
        )


def _compose(filename: str) -> dict:
    """读取并解析指定的 docker-compose YAML 文件。

    Args:
        filename: compose 文件名。

    Returns:
        解析后的 compose 配置字典。
    """
    return yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))


def _service_secret_names(service: dict) -> set[str]:
    """提取单个服务挂载的密钥名称集合。

    Args:
        service: compose 服务定义字典。

    Returns:
        该服务挂载的密钥名称集合。
    """
    names: set[str] = set()
    for value in service.get("secrets", []):
        if isinstance(value, str):
            names.add(value)
        else:
            names.add(str(value["source"]))
    return names


def test_x86_gitea_is_private_pinned_and_health_checked():
    """校验 x86 Gitea 为私有、镜像锁定且带健康检查。"""
    compose = _compose("docker-compose.yml")
    service = compose["services"]["gitea"]

    assert service["image"] == (
        "${GITEA_IMAGE:-gitea/gitea:1.26.4@sha256:"
        "8e25c717b8f748445e15ec46e0390f577cb628101184cb0a150d1dae126c1f39}"
    )
    assert "ports" not in service
    assert set(service["networks"]) == {"gitea_control", "gitea_storage"}
    assert service["healthcheck"]["test"][-1] == "http://localhost:3000/api/healthz"
    assert service["restart"] == "always"
    assert service["command"] == ["/usr/bin/s6-svscan", "/etc/s6"]


def test_gitea_has_separate_database_storage_and_initializers():
    """校验 Gitea 拥有独立的数据库、存储与初始化服务。"""
    compose = _compose("docker-compose.yml")
    services = compose["services"]

    assert {"gitea_db_init", "gitea_minio_init", "gitea"} <= set(services)
    assert "Tenon_gitea" in compose["volumes"]
    assert "Tenon_gitea" in services["gitea"]["volumes"][0]
    assert services["gitea_db_init"]["restart"] == "no"
    assert services["gitea_minio_init"]["restart"] == "no"


def test_reverse_proxy_authentication_isolated_from_untrusted_backend_services():
    """校验反向代理认证与不可信后端服务在网络层面隔离。"""
    compose = _compose("docker-compose.yml")
    services = compose["services"]

    assert compose["networks"]["gitea_control"]["internal"] is True
    assert compose["networks"]["gitea_storage"]["internal"] is True
    assert "gitea_control" in services["gitea"]["networks"]
    assert "gitea_control" in services["django_app"]["networks"]
    assert "gitea_control" in services["nginx"]["networks"]
    for name, service in services.items():
        if name not in {"gitea", "django_app", "nginx", "worker"}:
            assert "gitea_control" not in service.get("networks", [])

    assert set(services["gitea"]["networks"]) == {"gitea_control", "gitea_storage"}
    assert "gitea_control" in services["worker"]["networks"]
    assert services["scheduler"]["networks"] == ["backend"]
    for name in ("postgres", "rustfs", "gitea_db_init", "gitea_minio_init"):
        assert "gitea_storage" in services[name]["networks"]


def test_nginx_and_gitea_share_one_configurable_public_domain():
    """校验 nginx 与 Gitea 共享同一个可配置的公共域名。"""
    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        services = _compose(filename)["services"]
        assert services["gitea"]["environment"]["GITEA_DOMAIN"] == "${GITEA_DOMAIN:-git.panel.example.com}"
        assert services["nginx"]["environment"]["GITEA_DOMAIN"] == "${GITEA_DOMAIN:-git.panel.example.com}"
        assert services["nginx"]["entrypoint"] == [
            "/bin/sh",
            "/opt/tenon/nginx/entrypoint.sh",
        ]
        assert any("default.conf.template:ro" in mount for mount in services["nginx"]["volumes"])


def test_path_style_uses_panel_domain_and_gitea_base_path_for_root_url_defaults():
    """校验路径样式以面板域名与 Gitea 基路径构造根 URL 默认值。"""
    entrypoint = (PLUGIN_ROOT / "deploy/gitea/entrypoint.sh").read_text(
        encoding="utf-8"
    )
    assert "gitea_root_url=${GITEA_ROOT_URL-}" in entrypoint
    assert 'gitea_root_url="http://${panel_domain}${gitea_public_base_path}/"' in entrypoint
    assert 'gitea_root_url="https://${panel_domain}${gitea_public_base_path}/"' in entrypoint
    assert 'gitea_root_url="https://${gitea_domain}/"' in entrypoint
    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        gitea_environment = _compose(filename)["services"]["gitea"]["environment"]
        nginx_environment = _compose(filename)["services"]["nginx"]["environment"]
        assert gitea_environment["PANEL_DOMAIN"] == "${PANEL_DOMAIN:-localhost}"
        assert gitea_environment["GITEA_PUBLIC_URL_STYLE"] == (
            "${GITEA_PUBLIC_URL_STYLE:-base_path}"
        )
        assert gitea_environment["GITEA_PUBLIC_BASE_PATH"] == (
                "${GITEA_PUBLIC_BASE_PATH:-/plugins/training}"
        )
        assert gitea_environment["GITEA_ROOT_URL"] == "${GITEA_ROOT_URL:-}"
        assert nginx_environment["GITEA_PUBLIC_URL_STYLE"] == (
            "${GITEA_PUBLIC_URL_STYLE:-base_path}"
        )


def test_nginx_stream_is_the_only_public_gitea_ssh_entrypoint():
    """校验 nginx stream 是唯一的公共 Gitea SSH 入口。"""
    nginx_config = (ROOT / "deploy" / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    entrypoint = (ROOT / "deploy" / "nginx" / "entrypoint.sh").read_text(encoding="utf-8")

    # Gitea SSH 目标由入口脚本生成的 public-443-map.conf 声明（非明文
    # upstream 块），因此这里同时校验静态 stream 配置与生成规则。
    assert "resolver 127.0.0.11" in nginx_config
    assert "include /etc/nginx/tenon/public-443-map.conf;" in nginx_config
    assert "gitea:22" in entrypoint
    assert "listen 443;" in nginx_config
    assert "ssl_preread on;" in nginx_config
    assert "listen 2222;" not in nginx_config

    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        services = _compose(filename)["services"]
        gitea = services["gitea"]
        nginx = services["nginx"]

        assert "ports" not in gitea
        assert nginx["ports"] == ["80:80", "443:443"]
        assert gitea["environment"]["GITEA_SSH_PORT"] == "${GITEA_SSH_PORT:-443}"
        assert "gitea" in nginx["depends_on"]


def test_gitea_direct_s3_endpoint_and_nginx_s3_domain_are_configurable_together():
    """校验 Gitea 直连 S3 端点与 nginx S3 域名可协同配置。"""
    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        services = _compose(filename)["services"]
        gitea = services["gitea"]["environment"]
        nginx = services["nginx"]["environment"]

        assert gitea["GITEA_MINIO_ENDPOINT"] == (
            "${GITEA_MINIO_ENDPOINT:-rustfs:9000}"
        )
        assert gitea["GITEA_MINIO_USE_SSL"] == (
            "${GITEA_MINIO_USE_SSL:-false}"
        )
        assert nginx["S3_PUBLIC_DOMAIN"] == (
            "${S3_PUBLIC_DOMAIN:-storage.panel.example.com}"
        )


def test_gitea_uses_only_file_backed_declared_secrets():
    """校验 Gitea 仅使用文件型且已声明的密钥。"""
    compose = _compose("docker-compose.yml")

    assert GITEA_SECRET_NAMES <= set(compose["secrets"])
    mounted = _service_secret_names(compose["services"]["gitea"])
    assert mounted == GITEA_RUNTIME_SECRET_NAMES
    assert "gitea_backup_minio_access_key" not in mounted
    assert "gitea_backup_minio_secret_key" not in mounted

    environment = compose["services"]["gitea"].get("environment", {})
    serialized = json.dumps(environment, ensure_ascii=False).lower()
    assert "tenon123456" not in serialized
    assert "minio_secret" not in serialized
    assert "db_password" not in serialized


def test_gitea_operations_require_a_volume_backed_maintenance_lease():
    """校验 Gitea 运维操作需要卷承载的维护租约。"""
    entrypoint = (PLUGIN_ROOT / "deploy/gitea/entrypoint.sh").read_text(encoding="utf-8")
    maintenance = (PLUGIN_ROOT / "deploy/gitea/maintenance.sh").read_text(encoding="utf-8")

    assert "/run/tenon-maintenance/lease.json" in entrypoint
    assert "exit 75" in entrypoint
    assert "docker compose -f \"$compose_file\" stop gitea" in maintenance
    assert "backup_completed|restore_verified" in maintenance

    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        compose = _compose(filename)
        services = compose["services"]

        assert "Tenon_gitea_maintenance" in compose["volumes"]
        assert (
            "Tenon_gitea_maintenance:/run/tenon-maintenance:ro"
            in services["gitea"]["volumes"]
        )
        for service_name in ("gitea_backup", "gitea_restore"):
            service = services[service_name]
            assert service["environment"]["GITEA_MAINTENANCE_LEASE_ID"] == (
                "${GITEA_MAINTENANCE_LEASE_ID:-}"
            )
            assert "GITEA_BACKUP_MAINTENANCE_CONFIRMED" not in service["environment"]
            assert "GITEA_RESTORE_MAINTENANCE_CONFIRMED" not in service["environment"]
            assert "Tenon_gitea_maintenance:/maintenance" in service["volumes"]

        backup_secrets = _service_secret_names(services["gitea_backup"])
        restore_secrets = _service_secret_names(services["gitea_restore"])
        assert "gitea_lfs_verify_minio_access_key" not in backup_secrets
        assert "gitea_lfs_verify_minio_secret_key" not in backup_secrets
        assert {
            "gitea_lfs_verify_minio_access_key",
            "gitea_lfs_verify_minio_secret_key",
        } <= restore_secrets


def test_loongarch_requires_an_explicit_controlled_gitea_image():
    """校验 LoongArch 平台要求显式受控的 Gitea 镜像。"""
    compose = _compose("docker-compose.loongarch.yml")
    service = compose["services"]["gitea"]

    assert service["image"] == (
        "${GITEA_LOONGARCH_IMAGE:?GITEA_LOONGARCH_IMAGE is required for LoongArch}"
    )
    assert "ports" not in service
    assert service["healthcheck"]["test"][-1] == "http://localhost:3000/api/healthz"


def test_gitea_entrypoint_is_atomic_and_reads_docker_secrets():
    """校验 Gitea 入口脚本原子写入并从 Docker Secret 读取密钥。"""
    script = (PLUGIN_ROOT / "deploy/gitea/entrypoint.sh").read_text(encoding="utf-8")

    assert "umask 077" in script
    assert "app.ini.tmp" in script
    assert "mv -f" in script
    assert "/run/secrets/gitea_secret_key" in script
    assert "[storage]" in script
    assert "[storage.minio]" not in script
    assert "STORAGE_TYPE = minio" in script
    assert "MINIO_ENDPOINT = %s" in script
    assert "export MINIO_ACCESS_KEY=" in script
    assert "export MINIO_SECRET_KEY=" in script
    assert "export MINIO_ACCESS_KEY_ID" not in script
    assert "export MINIO_SECRET_ACCESS_KEY" not in script
    assert "MINIO_ACCESS_KEY_ID = %s" not in script
    assert "MINIO_SECRET_ACCESS_KEY = %s" not in script
    assert "SECRET_KEY_URI = file:/run/secrets/gitea_secret_key" in script
    assert "INTERNAL_TOKEN_URI = file:/run/secrets/gitea_internal_token" in script
    # Gitea 1.26.4 的 secret provider 只覆盖 SECURITY 层；oauth2/LFS 的 JWT 用
    # `*_URI` 会被运行时生成并回写明文，与 URI 键冲突触发 loadSecret fatal。
    # 这两个密钥必须从 Secret 文件读值后以明文写入 app.ini。
    assert "read_secret /run/secrets/gitea_lfs_jwt_secret" in script
    assert "read_secret /run/secrets/gitea_oauth2_jwt_secret" in script
    assert "printf 'LFS_JWT_SECRET = %s\\n' \"$lfs_jwt_secret\"" in script
    assert "printf 'JWT_SECRET = %s\\n' \"$oauth2_jwt_secret\"" in script
    assert "LFS_JWT_SECRET_URI" not in script
    assert "JWT_SECRET_URI" not in script
    assert "unset db_password s3_access_key s3_secret_key lfs_jwt_secret oauth2_jwt_secret" in script
    assert "START_SSH_SERVER = false" in script
    assert "unset db_password" in script


def test_gitea_attachment_storage_has_an_explicit_s3_prefix():
    """校验 Gitea 附件存储使用显式的 S3 对象前缀。"""
    script = (PLUGIN_ROOT / "deploy/gitea/entrypoint.sh").read_text(encoding="utf-8")

    # Gitea 1.26 从 [storage] 读取连接；[attachment] 仅覆盖对象前缀，
    # 从而避免其静默回退到本地磁盘。
    assert "printf '\\n[attachment]\\n'" in script
    assert "MINIO_BASE_PATH = attachments/" in script


def test_secret_generator_refuses_implicit_overwrite_and_uses_mode_0600():
    """校验密钥生成器拒绝隐式覆盖并以 0600 权限写入。"""
    script = (PLUGIN_ROOT / "scripts/generate_gitea_secrets.sh").read_text(encoding="utf-8")

    assert "--force" in script
    assert "--add-missing" in script
    assert "umask 077" in script
    assert "chmod 600" in script
    assert "openssl rand" in script
    assert "openssl rand -base64 32" in script


def test_s3_runtime_policy_cannot_access_backup_bucket():
    """校验 S3 运行时策略无法访问备份桶。"""
    policy = json.loads(
        (PLUGIN_ROOT / "deploy/gitea/minio-runtime-policy.json").read_text(encoding="utf-8")
    )
    serialized = json.dumps(policy["Statement"], ensure_ascii=False)

    assert "arn:aws:s3:::gitea" in serialized
    assert "gitea-backup" not in serialized
    assert "s3:DeleteBucket" not in serialized


def test_s3_backup_policy_cannot_mutate_runtime_bucket():
    """校验 S3 备份策略无法变更运行时桶。"""
    policy = json.loads(
        (PLUGIN_ROOT / "deploy/gitea/minio-backup-policy.json").read_text(encoding="utf-8")
    )
    serialized = json.dumps(policy["Statement"], ensure_ascii=False)

    assert "arn:aws:s3:::gitea-backup" in serialized
    assert '"arn:aws:s3:::gitea"' not in serialized
    assert "s3:DeleteBucket" not in serialized


def test_restore_and_inventory_identities_keep_backup_reads_and_live_version_listing_separate():
    """校验恢复与清单身份将备份读取与在线版本列举相互分离。"""
    restore_policy = json.loads(
        (PLUGIN_ROOT / "deploy/gitea/minio-restore-policy.json").read_text(encoding="utf-8")
    )
    inventory_policy = json.loads(
        (PLUGIN_ROOT / "deploy/gitea/minio-inventory-policy.json").read_text(encoding="utf-8")
    )
    script = (PLUGIN_ROOT / "deploy/gitea/restore.sh").read_text(encoding="utf-8")
    backup_script = (PLUGIN_ROOT / "deploy/gitea/backup.sh").read_text(encoding="utf-8")
    restore_serialized = json.dumps(restore_policy["Statement"], ensure_ascii=False)
    inventory_serialized = json.dumps(inventory_policy["Statement"], ensure_ascii=False)

    assert '"arn:aws:s3:::gitea"' not in restore_serialized
    assert "arn:aws:s3:::gitea-backup" in restore_serialized
    assert '"arn:aws:s3:::gitea"' in inventory_serialized
    inventory_object_actions = next(
        statement["Action"]
        for statement in inventory_policy["Statement"]
        if statement["Resource"] == ["arn:aws:s3:::gitea/*"]
    )
    assert inventory_object_actions == ["s3:ListMultipartUploadParts"]
    assert "rc --json ls --recursive --versions inventory/gitea" in script
    assert "live RustFS object-version inventory differs from backup" in script
    assert "rustfs_inventory.py" in script
    assert "backup set contains multiple object versions" in script
    assert "backup set contains a delete marker" in script
    assert "rc cp --version-id" in script
    assert 'rc stat "$target"' in backup_script
    assert "If-None-Match" not in backup_script

    backup_object_actions = next(
        statement["Action"]
        for statement in restore_policy["Statement"]
        if statement["Resource"] == ["arn:aws:s3:::gitea-backup/*"]
    )
    assert "s3:GetObject" in backup_object_actions


def test_lfs_verify_identity_can_read_only_the_lfs_object_prefix():
    """校验 LFS 校验身份仅能读取 LFS 对象前缀。"""
    policy = json.loads(
        (PLUGIN_ROOT / "deploy/gitea/minio-lfs-verify-policy.json").read_text(encoding="utf-8")
    )
    serialized = json.dumps(policy["Statement"], ensure_ascii=False)

    assert "arn:aws:s3:::gitea/lfs/*" in serialized
    assert "repo-archive" not in serialized
    assert "s3:ListBucket" not in serialized
    assert "s3:PutObject" not in serialized


def test_gitea_backup_utility_uses_pinned_clients_compatible_with_x86_database():
    """校验 Gitea 备份工具使用与 x86 数据库兼容的锁定客户端。"""
    dockerfile = (PLUGIN_ROOT / "deploy/gitea/backup.Dockerfile").read_text(encoding="utf-8")

    assert "rustfs/rc:v0.1.37@sha256:" in dockerfile
    assert "FROM ${RUSTFS_RC_IMAGE} AS rustfs_client" in dockerfile
    assert "COPY --from=rustfs_client /usr/bin/rc /usr/local/bin/rc" in dockerfile
    assert "FROM postgres:13-alpine@sha256:" in dockerfile
    assert "minio/mc" not in dockerfile
    assert "FROM postgres:15-alpine" not in dockerfile


def test_init_scripts_are_idempotent_and_do_not_log_secret_values():
    """校验初始化脚本幂等且不记录密钥值。"""
    db_script = (PLUGIN_ROOT / "deploy/gitea/init-db.sh").read_text(encoding="utf-8")
    s3_script = (PLUGIN_ROOT / "deploy/gitea/init-minio.sh").read_text(encoding="utf-8")

    assert "\\gexec" in db_script
    assert "pg_database" in db_script
    assert "set -x" not in db_script
    assert "rc bucket create --ignore-existing" in s3_script
    assert "rc bucket version enable" in s3_script
    assert "RUSTFS_INIT_MAX_ATTEMPTS" in s3_script
    assert "unable to connect to RustFS" in s3_script
    assert "rustfs-lifecycle-policy.json" in s3_script
    assert "set -x" not in s3_script


def test_gitea_minio_init_mounts_every_policy_its_script_references():
    """init-minio.sh 引用的每个 policy 文件都必须在两份 compose 中被挂载。

    历史事故：清理存储核算时误删了 `minio-inventory-policy.json` 的挂载，
    而该 policy 仍被 `init-minio.sh` 与备份/恢复链路使用。脚本是 `set -eu`，
    读不到文件即非零退出 → `gitea` 的依赖永不满足 → 生产 Gitea 起不来。
    """
    import re

    script = (
        PLUGIN_ROOT / "deploy/gitea/init-minio.sh"
    ).read_text(encoding="utf-8")
    referenced = set(re.findall(r"/policies/([A-Za-z0-9._-]+\.json)", script))
    assert referenced, "init-minio.sh 未引用任何 policy 文件"

    for filename in ("docker-compose.yml", "docker-compose.loongarch.yml"):
        service = _compose(filename)["services"]["gitea_minio_init"]
        mounted = {
            str(item).rsplit("/policies/", 1)[1].split(":")[0]
            for item in service.get("volumes", [])
            if "/policies/" in str(item)
        }
        assert referenced <= mounted, (
            f"{filename}: gitea_minio_init 缺少 policy 挂载 {sorted(referenced - mounted)}"
        )


def test_foundation_e2e_cleanup_removes_root_owned_test_secrets():
    """校验基础 E2E 清理会移除 root 所属的测试密钥。"""
    script = (PLUGIN_ROOT / "tests/e2e/gitea_foundation_e2e.sh").read_text(encoding="utf-8")

    assert '--network none' in script
    assert '--mount "type=bind,source=$tmp_dir,target=/cleanup"' in script
    assert 'rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?*' in script
