"""nginx 预签名 bucket 直通契约：Panel 入口必须按 bucket 名转发到对象存储。

S3_PUBLIC_ENDPOINT 配置为 Panel 地址（IP 直连）时，运行时与 Node 拿到的
path 风格预签名 URL 会打到 Panel 的 `/<bucket>/<key>`。这一 location 的
Host 与 Authorization 必须原样透传，否则 SigV4 校验必然失败；同时 bucket
名由 entrypoint 校验后渲染，禁止把任意前缀变成免认证的存储入口。
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
CONFIG = REPOSITORY_ROOT / "deploy/nginx/default.conf"
ENTRYPOINT = REPOSITORY_ROOT / "deploy/nginx/entrypoint.sh"

PANEL_DOMAIN = "192.168.1.112"
S3_BUCKET = "file-distribution"


def _rendered_template(bucket: str = S3_BUCKET) -> str:
    """渲染 nginx 模板占位符，模拟 entrypoint 生成实际配置的过程。"""
    text = CONFIG.read_text(encoding="utf-8")
    return (
        text.replace("__PANEL_DOMAIN__", PANEL_DOMAIN)
        .replace("__S3_BUCKET__", bucket)
        .replace("__GITEA_PUBLIC_BASE_PATH__", "/plugins/training")
        .replace("__WORKSPACE_RUNTIME_WORKSPACE_BASE_PATH__", "/panel/plugins/training")
    )


def _panel_block(text: str) -> str:
    """提取 Panel 入口 server 块（含 18443 上的全部 location）。"""
    start = text.index("upstream django_backend")
    server_start = text.index("server {", start)
    depth = 0
    for index in range(server_start, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[server_start : index + 1]
    raise AssertionError("unclosed Panel server block")


def _block(text: str, marker: str) -> str:
    """按大括号配平从配置文本中截取 marker 起始的完整块。"""
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    raise AssertionError(f"unclosed nginx block: {marker}")


def _entrypoint_result(**overrides: str) -> subprocess.CompletedProcess[str]:
    """以给定环境变量覆盖运行 nginx entrypoint 的配置校验子命令。"""
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PANEL_DOMAIN": PANEL_DOMAIN,
        "WORKSPACE_GATEWAY_WORKSPACE_ORIGIN": "https://192.168.1.112:18443",
        "WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE": "base_path",
        "WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH": "/panel/plugins/training",
    }
    environment.update(overrides)
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii") as secret_file:
        secret_file.write("A" * 48)
        secret_file.flush()
        environment["TRUSTED_INGRESS_SECRET_FILE"] = secret_file.name
        return subprocess.run(
            ["sh", str(ENTRYPOINT), "validate-config"],
            check=False,
            capture_output=True,
            env=environment,
            text=True,
        )


def test_panel_entry_proxies_presigned_bucket_paths_to_object_storage():
    """Panel 入口按 bucket 前缀直通对象存储，且原样透传签名相关请求头。"""
    panel = _panel_block(_rendered_template())
    location = _block(panel, f"location ^~ /{S3_BUCKET}/ {{")

    assert "set $s3_backend rustfs:9000;" in location
    assert "proxy_pass http://$s3_backend;" in location
    # 签名覆盖 Host 与 Authorization：两者必须原样进入对象存储。
    assert "proxy_set_header Host $http_host;" in location
    assert "proxy_set_header Authorization $http_authorization;" in location
    assert "proxy_set_header X-Forwarded-Proto $scheme;" in location
    # 直通对象存储不经过 Django，也不引入 Panel 会话。
    assert "django_backend" not in location
    assert "auth_request" not in location
    assert "client_max_body_size 0;" in location
    assert "proxy_request_buffering off;" in location
    assert "proxy_buffering off;" in location
    assert "limit_conn minio_s3_connections" in location
    assert "limit_req zone=minio_s3_requests" in location


def test_bucket_location_is_rendered_from_the_entrypoint():
    """bucket 名由 entrypoint 校验后渲染进模板，而非硬编码在配置里。"""
    entrypoint = ENTRYPOINT.read_text(encoding="utf-8")

    assert 's3_bucket=${S3_BUCKET:-file-distribution}' in entrypoint
    assert "validate_bucket \"$s3_bucket\" S3_BUCKET" in entrypoint
    assert "s|__S3_BUCKET__|$s3_bucket|g" in entrypoint


def test_entrypoint_rejects_bucket_names_that_break_the_location_prefix():
    """非法 bucket 名会让 location 前缀错位，entrypoint 必须拒绝。"""
    valid = _entrypoint_result(S3_BUCKET=S3_BUCKET)
    assert valid.returncode == 0, valid.stderr

    for bucket in ("bad/bucket", "..", "bad..bucket", "bad bucket", "-bucket", "ab"):
        result = _entrypoint_result(S3_BUCKET=bucket)
        assert result.returncode == 64, f"{bucket}: {result.stdout}{result.stderr}"
        assert "invalid S3_BUCKET" in result.stderr

    long_bucket = "b" * 64
    result = _entrypoint_result(S3_BUCKET=long_bucket)
    assert result.returncode == 64, result.stderr
    assert "invalid S3_BUCKET" in result.stderr


def test_entrypoint_default_bucket_matches_deployed_bucket():
    """默认 bucket 与编排里 S3 存储使用的名字一致，避免 location 静默错位。"""

    compose = yaml.safe_load((REPOSITORY_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    nginx_bucket = compose["services"]["nginx"]["environment"]["S3_BUCKET"]
    panel_bucket = compose["services"]["django_app"]["environment"]["S3_BUCKET"]

    assert nginx_bucket == "${S3_BUCKET:-file-distribution}"
    assert panel_bucket == S3_BUCKET
    assert f"${{S3_BUCKET:-{S3_BUCKET}}}" in ENTRYPOINT.read_text(encoding="utf-8")
