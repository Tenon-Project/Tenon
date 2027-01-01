"""插件网关 Nginx 外部 TLS 入口、配置校验与 Docker 编排边界安全测试（Task 14 / Group A）。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shutil
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[3]
NGINX_CONF = REPO_ROOT / "deploy/nginx/nginx.conf"
DEFAULT_CONF = REPO_ROOT / "deploy/nginx/default.conf"
SERVICE_PROXY_TEMPLATE = REPO_ROOT / "deploy/nginx/service-proxy.conf.template"
ENTRYPOINT_SH = REPO_ROOT / "deploy/nginx/entrypoint.sh"


def test_registry_auth_subrequest_preserves_public_host_and_challenge() -> None:
    """Registry 必须经过鉴权，并使用 Django 可识别的公网 Host。"""
    text = DEFAULT_CONF.read_text(encoding="utf-8")
    auth = text.split("location = /_registry_auth {", 1)[1].split("}", 1)[0]
    registry = text.split("location /v2/ {", 1)[1].split("}", 1)[0]
    assert "internal;" in auth
    assert "proxy_set_header Host $http_host;" in auth
    assert "proxy_pass_request_body off;" in auth
    assert 'proxy_set_header Content-Length "";' in auth
    assert "client_max_body_size 0;" in auth
    assert "auth_request /_registry_auth;" in registry
    assert "proxy_set_header Host $http_host;" in registry
    assert "add_header WWW-Authenticate" not in registry
    for compose in ("docker-compose.yml", "docker-compose.dev.yml", "docker-compose.loongarch.yml"):
        env = yaml.safe_load((REPO_ROOT / compose).read_text(encoding="utf-8"))["services"]["registry"]["environment"]
        assert env["REGISTRY_STORAGE_REDIRECT_DISABLE"] == "true"
        assert env["REGISTRY_HTTP_RELATIVEURLS"] == "true"


def _issue_cert_pair(
    dns_names: list[str],
    *,
    not_before: datetime,
    not_after: datetime,
) -> tuple[bytes, bytes]:
    """签发测试用 ECDSA P-256 证书与私钥 PEM。"""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    san = x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_names])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _base_entrypoint_env(tmp_path: Path) -> dict[str, str]:
    """构造 Nginx entrypoint.sh validate-config 的最小合法环境变量。"""
    secret_file = tmp_path / "ingress_secret"
    secret_file.write_text("a" * 48, encoding="utf-8")
    env = dict(os.environ)
    env.update({
        "PANEL_DOMAIN": "panel.tenon.test",
        "GITEA_DOMAIN": "git.tenon.test",
        "S3_PUBLIC_DOMAIN": "storage.tenon.test",
        "WORKSPACE_RUNTIME_WORKSPACE_DOMAIN": "workspaces.tenon.test",
        "WORKSPACE_RUNTIME_CONTROL_DOMAIN": "runtime-control.tenon.test",
        "WORKSPACE_GATEWAY_WORKSPACE_ORIGIN": "https://workspaces.tenon.test",
        "WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE": "base_path",
        "WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH": "/panel/plugins/training",
        "GITEA_PUBLIC_URL_STYLE": "base_path",
        "GITEA_PUBLIC_BASE_PATH": "/plugins/training",
        "S3_BUCKET": "file-distribution",
        "TRUSTED_INGRESS_SECRET_FILE": str(secret_file),
        "SERVICE_PROXY_TEMPLATE": str(SERVICE_PROXY_TEMPLATE),
    })
    return env


def test_nginx_templates_enforce_no_replay_unbuffered_streaming_and_internal_block() -> None:
    """验证 Nginx 模板关闭缓冲与自动重试、剥离外来身份头并封锁内部同步路径。"""
    default_text = DEFAULT_CONF.read_text(encoding="utf-8")
    lite_text = (REPO_ROOT / "deploy/lite/panel-locations.conf").read_text(encoding="utf-8")
    for path in ("/api/plugins/gateway/internal/", "/_gateway/internal/"):
        assert f"location ^~ {path} {{\n    return 404;" in lite_text
    sp_text = SERVICE_PROXY_TEMPLATE.read_text(encoding="utf-8")
    for internal in ("/api/plugins/training-core/git-http/", "/api/plugins/training-workspace/git-http/"):
        assert f"location ^~ {internal} {{\n    return 404;" in lite_text
        assert sp_text.count(f"location ^~ {internal} {{ return 404; }}") == 2
    nginx_text = NGINX_CONF.read_text(encoding="utf-8")

    # 1. 公共面板入口与泛子域/自定义域入口均必须硬拦截 /api/plugins/gateway/internal/
    assert "location ^~ /api/plugins/gateway/internal/" in default_text
    assert "location ^~ /api/plugins/gateway/internal/" in sp_text
    assert "location ^~ /_gateway/internal/" in sp_text

    # 2. 必须禁用 proxy_next_upstream 自动重试与请求/响应整包缓冲
    assert "proxy_next_upstream off;" in sp_text
    assert "proxy_request_buffering off;" in sp_text
    assert "proxy_buffering off;" in sp_text

    # 3. 必须剥离外来内部身份头并支持 HTTP/1.1 WebSocket 升级
    assert 'proxy_set_header X-Tenon-Gateway-Secret "";' in sp_text
    assert 'proxy_set_header X-Tenon-Verified-Gateway-Id "";' in sp_text
    assert 'proxy_set_header X-SM-Trusted-Ingress-Token "";' in sp_text
    assert 'proxy_set_header Forwarded "";' in sp_text
    assert "proxy_set_header Upgrade $http_upgrade;" in sp_text
    assert "$tenon_connection_upgrade" in nginx_text
    assert "return 421;" in sp_text

    # 4. 原有工作区 code-server、Git 数据面与节点终端 WS 路由必须完整保留
    assert "http://workspace_runtime_gateway:8080" in default_text
    assert "location ^~ /git/" in default_text
    assert "location ^~ /ws/node/terminal/" in default_text


def test_entrypoint_disabled_by_default_and_validates_san_expiry_key_and_collisions(tmp_path: Path) -> None:
    """功能关闭时零新依赖通过；启用时严格校验域名冲突、路径重叠、SAN、证书过期与私钥匹配。"""
    sh_bin = shutil.which("sh")
    assert sh_bin is not None

    # 1. 默认关闭（GATEWAY_SERVICE_PROXY_ENABLED 未设置）：无需任何服务代理域名或证书即可通过
    disabled_env = _base_entrypoint_env(tmp_path)
    disabled_env.pop("GATEWAY_SERVICE_PROXY_ENABLED", None)
    res_disabled = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=disabled_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_disabled.returncode == 0, res_disabled.stderr

    # 准备合法的泛子域与自定义域证书
    now = datetime.now(timezone.utc)
    tls_dir = tmp_path / "service-tls"
    tls_dir.mkdir()
    wc_cert, wc_key = _issue_cert_pair(
        ["*.apps.tenon.test"],
        not_before=now - timedelta(hours=1),
        not_after=now + timedelta(days=30),
    )
    cu_cert, cu_key = _issue_cert_pair(
        ["custom.tenon.test"],
        not_before=now - timedelta(hours=1),
        not_after=now + timedelta(days=30),
    )
    (tls_dir / "wildcard.fullchain.pem").write_bytes(wc_cert)
    (tls_dir / "wildcard.privkey.pem").write_bytes(wc_key)
    (tls_dir / "custom.fullchain.pem").write_bytes(cu_cert)
    (tls_dir / "custom.privkey.pem").write_bytes(cu_key)

    enabled_env = _base_entrypoint_env(tmp_path)
    enabled_env.update({
        "GATEWAY_SERVICE_PROXY_ENABLED": "1",
        "SERVICE_PROXY_APPS_ZONE": "apps.tenon.test",
        "SERVICE_PROXY_CUSTOM_DOMAIN": "custom.tenon.test",
        "SERVICE_PROXY_PATH_PREFIX": "/plugins-gw",
        "SERVICE_PROXY_UPSTREAMS": "gateway-a:8095,gateway-b:8095",
        "SERVICE_PROXY_TLS_DIRECTORY": str(tls_dir),
    })
    res_ok = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=enabled_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr

    # 网关启用时不能因为镜像缺少 OpenSSL 而跳过证书校验。
    tools_dir = tmp_path / "without-openssl"
    tools_dir.mkdir()
    for executable in ("grep", "tr", "awk", "sed"):
        tool = shutil.which(executable)
        assert tool is not None
        (tools_dir / executable).symlink_to(tool)
    no_crypto = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=dict(enabled_env, PATH=str(tools_dir)),
        capture_output=True, text=True, check=False,
    )
    assert no_crypto.returncode == 64
    assert "OpenSSL" in no_crypto.stderr
    disabled_without_crypto = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=dict(disabled_env, PATH=str(tools_dir)),
        capture_output=True, text=True, check=False,
    )
    assert disabled_without_crypto.returncode == 0, disabled_without_crypto.stderr

    # 2. 与面板保留域名重复必须拒绝
    dup_host_env = dict(enabled_env, SERVICE_PROXY_CUSTOM_DOMAIN="panel.tenon.test")
    assert (
        subprocess.run(
            [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
            env=dup_host_env,
            capture_output=True,
            text=True,
            check=False,
        ).returncode
        == 64
    )

    # DNS 域名比较必须不区分大小写；保留入口不得落入泛域名。
    for unsafe_env in (
        dict(enabled_env, SERVICE_PROXY_CUSTOM_DOMAIN="PANEL.tenon.test"),
        dict(enabled_env, PANEL_DOMAIN="panel.apps.tenon.test"),
    ):
        rejected = subprocess.run(
            [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
            env=unsafe_env, capture_output=True, text=True, check=False,
        )
        assert rejected.returncode == 64
        assert "collide" in rejected.stderr

    # 3. 路径前缀与 /api 或工作区路径重叠必须拒绝
    overlap_env = dict(enabled_env, SERVICE_PROXY_PATH_PREFIX="/api/gw")
    assert (
        subprocess.run(
            [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
            env=overlap_env,
            capture_output=True,
            text=True,
            check=False,
        ).returncode
        == 64
    )

    # 4. 私钥与证书不匹配必须拒绝
    bad_key_dir = tmp_path / "bad-key-tls"
    shutil.copytree(tls_dir, bad_key_dir)
    _other_cert, other_key = _issue_cert_pair(
        ["*.apps.tenon.test"],
        not_before=now - timedelta(hours=1),
        not_after=now + timedelta(days=30),
    )
    (bad_key_dir / "wildcard.privkey.pem").write_bytes(other_key)
    bad_key_env = dict(enabled_env, SERVICE_PROXY_TLS_DIRECTORY=str(bad_key_dir))
    res_bad_key = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=bad_key_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad_key.returncode == 64
    assert "mismatch" in res_bad_key.stderr

    # 5. SAN 不覆盖目标域名必须拒绝
    bad_san_dir = tmp_path / "bad-san-tls"
    shutil.copytree(tls_dir, bad_san_dir)
    wrong_san_cert, wrong_san_key = _issue_cert_pair(
        ["wrong.example.org"],
        not_before=now - timedelta(hours=1),
        not_after=now + timedelta(days=30),
    )
    (bad_san_dir / "custom.fullchain.pem").write_bytes(wrong_san_cert)
    (bad_san_dir / "custom.privkey.pem").write_bytes(wrong_san_key)
    bad_san_env = dict(enabled_env, SERVICE_PROXY_TLS_DIRECTORY=str(bad_san_dir))
    res_bad_san = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=bad_san_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad_san.returncode == 64
    assert "SAN" in res_bad_san.stderr

    # 6. 已过期证书必须拒绝
    exp_dir = tmp_path / "expired-tls"
    shutil.copytree(tls_dir, exp_dir)
    exp_cert, exp_key = _issue_cert_pair(
        ["custom.tenon.test"],
        not_before=now - timedelta(days=10),
        not_after=now - timedelta(hours=1),
    )
    (exp_dir / "custom.fullchain.pem").write_bytes(exp_cert)
    (exp_dir / "custom.privkey.pem").write_bytes(exp_key)
    exp_env = dict(enabled_env, SERVICE_PROXY_TLS_DIRECTORY=str(exp_dir))
    res_exp = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=exp_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_exp.returncode == 64
    assert "expired" in res_exp.stderr
    # 尚未生效的证书同样不能进入流量发布。
    future_dir = tmp_path / "not-yet-valid-tls"
    shutil.copytree(tls_dir, future_dir)
    future_cert, future_key = _issue_cert_pair(
        ["custom.tenon.test"],
        not_before=now + timedelta(days=1),
        not_after=now + timedelta(days=30),
    )
    (future_dir / "custom.fullchain.pem").write_bytes(future_cert)
    (future_dir / "custom.privkey.pem").write_bytes(future_key)
    not_yet_valid = subprocess.run(
        [sh_bin, str(ENTRYPOINT_SH), "validate-config"],
        env=dict(enabled_env, SERVICE_PROXY_TLS_DIRECTORY=str(future_dir)),
        capture_output=True, text=True, check=False,
    )
    assert not_yet_valid.returncode == 64
    assert "not yet valid" in not_yet_valid.stderr



def test_registered_git_bodyless_auth_allows_streaming_pack_size() -> None:
    """The internal auth subrequests retain the original request size but do not proxy its body."""
    folder = REPO_ROOT / "src/plugins/training/training-workspace/deploy/registered-gateway"
    for filename, location in (("git-entry.conf", "/_registered_git_auth"), ("adapters.conf", "/_redeem")):
        conf = (folder / filename).read_text(encoding="utf-8")
        internal = conf.split(f"location = {location} {{", 1)[1].split("}", 1)[0]
        assert "internal;" in internal
        assert "proxy_pass_request_body off;" in internal
        assert 'proxy_set_header Content-Length "";' in internal
        assert "client_max_body_size 0;" in internal

def test_compose_files_preserve_disabled_default_and_define_dual_gateway_acceptance() -> None:
    """核对全量、Lite、LoongArch 编排默认关闭新监听，且验收叠加拓扑定义双网关 gateway-a / gateway-b。"""
    for rel_path in ("docker-compose.yml", "docker-compose.lite.yml", "docker-compose.loongarch.yml", "docker-compose.dev.yml"):
        raw = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "GATEWAY_SERVICE_PROXY_ADDR: ${GATEWAY_SERVICE_PROXY_ADDR:-}" in raw
        for relay_field in ("ADDR", "ADVERTISE_ADDR", "CA_CERT_PATH", "TLS_CERT_PATH", "TLS_KEY_PATH"):
            key = f"GATEWAY_RELAY_{relay_field}"
            assert f"{key}: ${{{key}:-}}" in raw
        assert ":/run/tenon-relay:ro" in raw
        assert ":9444:9444" not in raw

    acc_path = REPO_ROOT / "deploy/gateway/compose.acceptance.yml"
    assert acc_path.is_file()
    acc_text = acc_path.read_text(encoding="utf-8")
    assert 'GATEWAY_ID: "gateway-a"' in acc_text
    assert 'GATEWAY_ID: "gateway-b"' in acc_text
    assert "node_gateway_b:" in acc_text
    assert 'GATEWAY_RELAY_ADVERTISE_ADDR: "gateway-a:9444"' in acc_text
    assert 'GATEWAY_RELAY_ADVERTISE_ADDR: "gateway-b:9444"' in acc_text
    assert "TENON_GW_ACC_RELAY_A_TLS_HOST_PATH:?" in acc_text
    assert "TENON_GW_ACC_RELAY_B_TLS_HOST_PATH:?" in acc_text
    assert "test_node:" in acc_text
    assert "test_upstream:" in acc_text
