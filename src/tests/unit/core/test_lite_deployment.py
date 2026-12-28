"""最小部署（lite）编排的静态契约测试。

这些测试固定单板 / 低配服务器部署必须成立的约束，防止后续改动退回会阻断部署的配置。
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[4]
COMPOSE = "docker-compose.lite.yml"
DOCKERFILE = "Dockerfile.arm64"
TEMPLATE = "deploy/lite/default.conf.template"
LOCATIONS = "deploy/lite/panel-locations.conf"
ENTRYPOINT = "deploy/lite/nginx-entrypoint.sh"


def _compose() -> dict:
    """读取 lite 编排。"""
    return yaml.safe_load((ROOT / COMPOSE).read_text(encoding="utf-8"))


def test_lite_compose_only_runs_services_that_fit_a_single_board() -> None:
    """精简编排不引入 Gitea、TDengine、guacd、Workspace 网关等重服务。"""

    services = set(_compose()["services"])

    assert services == {
        "postgres",
        "redis",
        "node_gateway",
        "django_app",
        "nginx",
        "worker",
        "scheduler",
    }


def test_lite_app_builds_from_a_configurable_dockerfile() -> None:
    """应用构建文件必须可覆盖：lite 默认 arm64 Dockerfile，x86 低配主机可切换。"""

    services = _compose()["services"]
    django_app = services["django_app"]

    assert django_app["build"]["dockerfile"] == "${TENON_LITE_APP_DOCKERFILE:-Dockerfile.arm64}"
    assert django_app["build"]["dockerfile"].split(":-", 1)[1].removesuffix("}") == DOCKERFILE
    for name in ("worker", "scheduler"):
        assert services[name]["build"] == django_app["build"]
        assert services[name]["image"] == django_app["image"]
        assert services[name]["environment"] == django_app["environment"]


def test_lite_health_check_excludes_optional_tdengine() -> None:
    """没有时序库时 /healthz 仍须能通过，否则容器永远等不到 healthy。"""

    environment = _compose()["services"]["django_app"]["environment"]

    assert environment["TENON_HEALTH_REQUIRED_CHECKS"] == "database,cache"


def _literal_hosts(allowed_hosts: str) -> list[str]:
    """取出 ALLOWED_HOSTS 里编排写死的主机名，排除运维可变的插值项。"""
    return [item for item in allowed_hosts.split(",") if item and not item.startswith("${")]


def _django_accepts(host: str) -> bool:
    """Django 在比对 ALLOWED_HOSTS 之前先解析主机名，带下划线等非法名直接被拒。"""
    from django.http.request import split_domain_port

    return split_domain_port(host)[0] != ""


def test_lite_allowed_hosts_includes_container_service_names() -> None:
    """容器互调使用的主机名必须能被 Django 接受，否则反代与容器互调会 400。"""

    services = _compose()["services"]
    allowed_hosts = _literal_hosts(services["django_app"]["environment"]["ALLOWED_HOSTS"])

    for name in ("panel-internal", "nginx", "worker", "scheduler"):
        assert name in allowed_hosts
    for name in allowed_hosts:
        assert _django_accepts(name), f"Django 不接受的主机名: {name}"


def test_lite_internal_callers_reach_panel_by_an_accepted_host() -> None:
    """节点网关刷新节点 RPC 策略时带的主机名必须可被 Django 接受且能在容器网络内解析。

    服务名 django_app 带下划线，Django 在比对 ALLOWED_HOSTS 之前就判其非法：
    以它作为内部地址时每次策略刷新都被 400 拒绝，节点无法执行 RPC。
    """
    from urllib.parse import urlsplit

    services = _compose()["services"]
    gateway_url = services["node_gateway"]["environment"]["TENON_PANEL_INTERNAL_URL"]
    host = urlsplit(gateway_url).hostname or ""

    assert _django_accepts(host)
    django_networks = services["django_app"]["networks"]
    backend = django_networks["backend"] if isinstance(django_networks, dict) else {}
    assert host in set(backend.get("aliases") or ()) | {"django_app"}


def test_lite_nginx_keeps_client_port_when_deriving_panel_urls() -> None:
    """Panel 按请求 Host 派生对外 URL，/api/ 与 /ws/ 段不得丢掉客户端访问端口。"""

    locations = (ROOT / LOCATIONS).read_text(encoding="utf-8")

    for marker in ("location /api/ {", "location /ws/ {"):
        block = locations.split(marker, 1)[1].split("\n}", 1)[0]
        assert "proxy_set_header Host $http_host;" in block, marker


def test_lite_secrets_are_required_not_defaulted() -> None:
    """生产密钥缺失时必须让编排直接失败，而不是静默使用占位值。"""

    environment = _compose()["services"]["django_app"]["environment"]

    assert environment["DJANGO_SECRET_KEY"].startswith("${DJANGO_SECRET_KEY:?")
    assert environment["JWT_SECRET_KEY"].startswith("${JWT_SECRET_KEY:?")
    assert environment["DEBUG"] == "False"


def test_lite_nginx_resolves_upstream_dynamically() -> None:
    """容器重建会换 IP，upstream 必须按请求重新解析，否则重启后持续 502。"""

    template = (ROOT / TEMPLATE).read_text(encoding="utf-8")

    assert "resolver 127.0.0.11" in template
    assert "server django_app:8000 resolve;" in template


def test_lite_nginx_serves_spa_and_forwards_api_and_websocket() -> None:
    """入口必须同时提供 SPA 回退、REST 代理与 WebSocket 升级通道。"""

    locations = (ROOT / LOCATIONS).read_text(encoding="utf-8")

    assert "root /www/static;" in locations
    assert "try_files $uri $uri/ /index.html;" in locations
    assert "proxy_pass http://django_backend/api/;" in locations
    assert "proxy_pass http://django_backend/ws/;" in locations
    assert "proxy_set_header Upgrade $http_upgrade;" in locations


def test_lite_nginx_provides_https_for_webcrypto_login() -> None:
    """登录依赖 WebCrypto RSA-OAEP，只有 HTTPS/localhost 才暴露 crypto.subtle。"""

    template = (ROOT / TEMPLATE).read_text(encoding="utf-8")
    entrypoint = (ROOT / ENTRYPOINT).read_text(encoding="utf-8")

    assert "listen 443 ssl;" in entrypoint
    assert "ssl_certificate" in entrypoint
    assert "__TLS_REDIRECT__" in template
    assert "__HTTPS_SERVER__" in template
    # 明文入口必须整体跳转到 HTTPS，且跳转目标固定为配置主机名，
    # 不使用客户端 Host（那会构成开放重定向）。
    assert "return 301 https://%s$request_uri;" in entrypoint
    assert '$host$request_uri' not in entrypoint


def test_lite_static_assets_come_from_a_prebuilt_directory() -> None:
    """单板内存不足以跑 vite build，产物必须由外部构建后挂载。"""

    nginx = _compose()["services"]["nginx"]
    mounts = nginx["volumes"]

    assert any("STATIC_DIRECTORY" in mount and ":/www/static:ro" in mount for mount in mounts)


def test_lite_postgres_and_redis_are_memory_bounded() -> None:
    """1GB 设备上必须显式限制数据库与缓存的内存占用。"""

    services = _compose()["services"]

    assert "shared_buffers=128MB" in services["postgres"]["command"]
    assert "max_connections=40" in services["postgres"]["command"]
    # 具体数值可调整，但必须显式给出上限而不是让 redis 无界增长。
    assert re.search(r"--maxmemory \d+mb", services["redis"]["command"])


def test_lite_health_check_host_is_always_allowed() -> None:
    """探针固定用 127.0.0.1，回环地址必须无条件保留在 ALLOWED_HOSTS。

    运维把 ALLOWED_HOSTS 换成主机 IP 时若丢掉了回环地址，探针会被
    Django 以 400 拒绝，django_app 永不 healthy，worker/scheduler 静默不启动。
    """

    environment = _compose()["services"]["django_app"]["environment"]
    rendered = environment["ALLOWED_HOSTS"]

    # 回环地址必须在可变插值之外硬编码，不能依赖 ALLOWED_HOSTS。
    prefix = rendered.split("${")[0]
    assert "127.0.0.1" in prefix
    healthcheck = _compose()["services"]["django_app"]["healthcheck"]["test"][-1]
    assert "http://127.0.0.1:8000/healthz" in healthcheck


def test_lite_example_env_declares_every_required_variable() -> None:
    """示例 env 必须覆盖编排里所有 `:?` 必填变量，否则照文档操作会直接失败。"""

    compose_text = (ROOT / COMPOSE).read_text(encoding="utf-8")
    example_text = (ROOT / ".env.lite.example").read_text(encoding="utf-8")

    required = set(re.findall(r"\$\{([A-Z0-9_]+):\?", compose_text))
    declared = set(re.findall(r"^([A-Z0-9_]+)=", example_text, flags=re.MULTILINE))

    missing = required - declared
    assert not missing, f"示例 env 缺少必填变量: {sorted(missing)}"


def test_lite_env_files_are_gitignored_but_templates_tracked() -> None:
    """真实 env 含密钥，绝不能进版本库；示例模板必须可跟踪。"""

    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")

    assert ".env.*" in gitignore
    assert "!.env.*.example" in gitignore
    # 排除规则必须排在包含规则之前，否则 .env.lite 会被 !.env.*.example 放行。
    assert gitignore.index(".env.*") < gitignore.index("!.env.*.example")


def test_lite_redis_never_evicts_keys_without_ttl() -> None:
    """淘汰 jwt_blacklist 或未消费队列会导致登出失效或任务丢失。

    这两类键本身都带 TTL，因此 volatile-lru 与 allkeys-lru 一样会淘汰它们；
    只有 noeviction 能保证写满时报错而不是静默丢弃安全状态。
    """

    command = _compose()["services"]["redis"]["command"]

    assert "--maxmemory-policy noeviction" in command
    for eviction in ("allkeys-lru", "volatile-lru"):
        assert eviction not in command


def test_lite_daphne_port_is_not_published_by_default() -> None:
    """明文 Daphne 端口不得暴露到 0.0.0.0；SFTP 端口独立发布供客户端上传。"""

    ports = _compose()["services"]["django_app"]["ports"]

    assert ports == [
        "${PANEL_BIND_ADDRESS:-127.0.0.1}:${PANEL_PORT:-8000}:8000",
        "${SFTPGO_PUBLISH_PORT:-2022}:${SFTPGO_SFTP_PORT:-2022}",
    ]


def test_lite_nginx_forwards_websocket_upgrade_for_plugin_routes() -> None:
    """插件 WebSocket 走 /api/plugins/{id}/ws/，/api/ 段必须转发升级头。"""

    locations = (ROOT / LOCATIONS).read_text(encoding="utf-8")
    api_block = locations.split("location /api/ {", 1)[1].split("\n}", 1)[0]

    assert "proxy_http_version 1.1;" in api_block
    assert "proxy_set_header Upgrade $http_upgrade;" in api_block
    assert "proxy_set_header Connection $connection_upgrade;" in api_block


def test_lite_nginx_healthz_covers_trailing_slash() -> None:
    """`/healthz/` 若落到 SPA 回退会返回 200 HTML，让监控误判为健康。"""

    locations = (ROOT / LOCATIONS).read_text(encoding="utf-8")

    assert r"location ~ ^/healthz/?$" in locations


def test_lite_nginx_entrypoint_does_not_delete_operator_certificates() -> None:
    """只要卷里存在任何证书材料，脚本就不得写入、删除或移动文件。

    自动重签只是便利，不值得承担误删运维证书的风险，因此 entrypoint 不做
    任何类型判断。这里做结构性检查；行为覆盖在
    tests/unit/core/test_arm64_nginx_certificate.py（实际执行脚本并比对摘要）。
    """

    entrypoint = (ROOT / ENTRYPOINT).read_text(encoding="utf-8")

    assert "leaving it untouched" in entrypoint
    # 除生成路径外不得出现删除或改名动作。
    for destructive in ("backup_existing_material", "*.broken.", "rm -f \"$certificate\""):
        assert destructive not in entrypoint, f"仍存在破坏性操作: {destructive}"
    # 已废弃的状态判断不应残留。
    for removed in ("subject.stamp", "expected_stamp", "is_our_self_signed"):
        assert removed not in entrypoint, f"残留已废弃逻辑: {removed}"
    # 明文跳转目标不得使用客户端 Host（开放重定向）。
    assert '$host$request_uri' not in entrypoint


def test_lite_nginx_entrypoint_guards_certificate_inputs() -> None:
    """签发参数会进入 -subj/-addext，必须先校验避免注入额外 CN/SAN。"""

    entrypoint = (ROOT / ENTRYPOINT).read_text(encoding="utf-8")

    assert "validate_hostname" in entrypoint
    assert "validate_ipv4" in entrypoint


def test_lite_dockerfile_replaces_security_mirror_before_main_mirror() -> None:
    """debian-security 主机名以 /debian 为前缀，先替换主源会让安全源永不命中。"""

    dockerfile = (ROOT / DOCKERFILE).read_text(encoding="utf-8")

    security_index = dockerfile.index("DEBIAN_SECURITY_MIRROR}|g")
    main_index = dockerfile.index("${DEBIAN_MIRROR}|g")
    assert security_index < main_index


def test_lite_entrypoint_validates_each_ipv4_octet() -> None:
    """只校验形状会放过 999.999.999.999，openssl 随后失败且提示不明。"""

    entrypoint = (ROOT / ENTRYPOINT).read_text(encoding="utf-8")

    assert "validate_ipv4" in entrypoint
    assert '[ "$octet" -le 255 ]' in entrypoint


def test_lite_dockerfile_uses_architecture_neutral_base_and_mirror() -> None:
    """基础镜像必须是多架构官方镜像，并默认使用国内 Debian 源。"""

    dockerfile = (ROOT / DOCKERFILE).read_text(encoding="utf-8")

    assert "FROM python:3.13.18-slim-trixie" in dockerfile
    assert "ARG DEBIAN_MIRROR" in dockerfile
    # 精简部署不编译扩展，不应把 gcc/libpq-dev 带进镜像。
    assert "gcc" not in dockerfile.split("apt-get install")[1].split("\n\n")[0]
