"""Git 数据面部署契约：nginx 关闭请求缓冲且不经过 Django auth_request。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _git_block() -> str:
    """提取 nginx 配置中的 ``location ^~ /git/`` 块。"""
    text = (ROOT / "deploy/nginx/default.conf").read_text(encoding="utf-8")
    start = text.index("location ^~ /git/")
    end = text.index("\n\tlocation /api/", start)
    return text[start:end]


def test_nginx_git_data_plane_disables_request_buffering():
    """Git pack 必须直连独立数据面，不能在 nginx/Django 落盘。"""
    text = (ROOT / "deploy/nginx/default.conf").read_text(encoding="utf-8")
    assert "upstream git_gateway" in text
    assert "server git_gateway:8011" in text
    block = _git_block()
    assert "proxy_pass http://git_gateway" in block
    assert "proxy_request_buffering off" in block
    assert "proxy_buffering off" in block
    assert "client_max_body_size 0" in block
    assert "Authorization $http_authorization" in block
    directives = "\n".join(
        line for line in block.splitlines() if not line.strip().startswith("#")
    )
    assert "auth_request" not in directives
    assert "proxy_http_version 1.1" in directives


def test_compose_and_requirements_ship_git_gateway():
    """完整编排提供数据面服务，依赖声明包含 boto3/uvicorn。"""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "git_gateway:" in compose
    assert "run_git_gateway" in compose
    assert "GIT_GATEWAY_PORT" in compose
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "boto3" in requirements
    assert "uvicorn" in requirements


def test_git_gateway_has_no_tempfile_or_subprocess():
    """数据面不得写临时文件，也不得调用 git 子进程。"""
    gateway = ROOT / "src/apps/plugin/core/git_push_gateway"
    source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in gateway.glob("*.py")
    )
    assert "import subprocess" not in source
    assert "import tempfile" not in source
    assert "request.body" not in source
