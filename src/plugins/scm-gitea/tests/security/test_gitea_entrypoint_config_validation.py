"""Gitea 入口脚本 validate-config 子命令的非密钥配置校验测试。"""
from __future__ import annotations
from src.tests.plugin_modules import REPOSITORY_ROOT

import os
import subprocess
from pathlib import Path

import pytest


ROOT = REPOSITORY_ROOT / "src"
ENTRYPOINT = ROOT / "plugins/scm-gitea/deploy/gitea/entrypoint.sh"


def _validate_config(**overrides: str) -> subprocess.CompletedProcess[str]:
    """以给定环境变量覆盖运行入口脚本的 validate-config 子命令。

    Args:
        **overrides: 注入到子进程环境的键值对。

    Returns:
        子进程的 CompletedProcess 结果。
    """
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    env.update(overrides)
    return subprocess.run(
        ["sh", str(ENTRYPOINT), "validate-config"],
        check=False,
        capture_output=True,
        env=env,
        text=True,
    )


@pytest.mark.parametrize(
    "environment",
    [
        {},
        {
            "GITEA_DOMAIN": "git.example.com",
            "GITEA_ROOT_URL": "https://git.example.com/git/",
            "GITEA_SSH_DOMAIN": "ssh.git.example.com",
            "GITEA_SSH_PORT": "443",
            "GITEA_MINIO_ENDPOINT": "storage.example.com:9443",
            "GITEA_MINIO_USE_SSL": "true",
            "GITEA_MINIO_SERVE_DIRECT": "true",
        },
        {
            # 容器本地 URL 供真实的基础设施 E2E 使用。
            "GITEA_ROOT_URL": "http://gitea:3000/",
            "GITEA_MINIO_ENDPOINT": "s3:9000",
        },
        {
            "PANEL_DOMAIN": "localhost",
            "GITEA_PUBLIC_URL_STYLE": "base_path",
            "GITEA_PUBLIC_BASE_PATH": "/gitea",
        },
        {
            # 部署现场 443 被宿主占用时，SSH 入口按管理员选择的端口发布。
            "PANEL_DOMAIN": "192.168.1.112",
            "GITEA_SSH_DOMAIN": "192.168.1.112",
            "GITEA_SSH_PORT": "2022",
            "GITEA_PUBLIC_URL_STYLE": "base_path",
            "GITEA_PUBLIC_BASE_PATH": "/plugins/training",
        },
    ],
)
def test_entrypoint_accepts_supported_non_secret_configuration(
    environment: dict[str, str],
):
    """校验入口脚本接受受支持的非密钥配置组合。"""
    result = _validate_config(**environment)

    assert result.returncode == 0, result.stderr
    assert result.stdout == "gitea startup: configuration is valid\n"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("GITEA_DOMAIN", "git.example.com\n[security]"),
        ("GITEA_DOMAIN", "git.example.com\rINTERNAL_TOKEN = injected"),
        ("GITEA_DOMAIN", "https://git.example.com"),
        ("GITEA_DOMAIN", "-git.example.com"),
        ("GITEA_DOMAIN", "git..example.com"),
        ("GITEA_ROOT_URL", "git+ssh://git.example.com/"),
        ("GITEA_ROOT_URL", "https://user@git.example.com/"),
        ("GITEA_ROOT_URL", "https://git.example.com/?next=/admin"),
        ("GITEA_ROOT_URL", "https://git.example.com/#fragment"),
        ("GITEA_ROOT_URL", "https://git.example.com/git"),
        ("GITEA_ROOT_URL", "https://git.example.com/a/../admin/"),
        ("GITEA_ROOT_URL", "https://git.example.com:65536/"),
        ("GITEA_SSH_DOMAIN", "git.example.com:22"),
        ("GITEA_SSH_DOMAIN", "git.example.com\tSSH_PORT = 22"),
        ("GITEA_SSH_PORT", "0"),
        ("GITEA_SSH_PORT", "02222"),
        ("GITEA_SSH_PORT", "65536"),
        ("GITEA_SSH_PORT", "999999999999999999999999999999"),
        ("GITEA_SSH_PORT", "22\nROOT_URL = https://attacker.invalid/"),
        ("GITEA_MINIO_ENDPOINT", "https://s3:9000"),
        ("GITEA_MINIO_ENDPOINT", "user@s3:9000"),
        ("GITEA_MINIO_ENDPOINT", "s3:9000/bucket"),
        ("GITEA_MINIO_ENDPOINT", "s3:0"),
        ("GITEA_MINIO_ENDPOINT", "s3:9000\rMINIO_USE_SSL = false"),
        ("GITEA_MINIO_USE_SSL", "TRUE"),
        ("GITEA_MINIO_USE_SSL", "false\n[database]"),
        ("GITEA_MINIO_SERVE_DIRECT", "1"),
        ("GITEA_PUBLIC_URL_STYLE", "random"),
        ("GITEA_PUBLIC_BASE_PATH", "/api"),
        ("GITEA_PUBLIC_BASE_PATH", "/gitea/../api"),
    ],
)
def test_entrypoint_rejects_unsafe_non_secret_configuration(name: str, value: str):
    """校验入口脚本拒绝不安全的非密钥配置并脱敏错误输出。"""
    result = _validate_config(**{name: value})

    assert result.returncode == 64
    assert f"invalid {name}" in result.stderr
    assert value not in result.stderr
    assert result.stdout == ""
