"""生产对象存储与时序数据库部署边界回归测试。"""
from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.loongarch.yml")


def _compose(filename: str) -> dict:
    """读取并解析指定的 Docker Compose 编排文件。"""
    return yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))


def test_production_storage_services_are_private_and_require_nondefault_configuration():
    """对象存储与时序库不暴露端口，凭据与公网端点必须由环境变量强制提供。"""
    for filename in COMPOSE_FILES:
        services = _compose(filename)["services"]
        rustfs = services["rustfs"]
        tdengine = services["tdengine"]
        django = services["django_app"]

        assert "ports" not in rustfs
        assert "ports" not in tdengine
        assert "latest" not in str(rustfs["image"])
        assert "latest" not in str(tdengine["image"])
        assert ":?" in str(rustfs["image"])
        assert ":?" in str(tdengine["image"])

        assert rustfs["environment"]["RUSTFS_ACCESS_KEY"].startswith("${RUSTFS_ACCESS_KEY:?")
        assert rustfs["environment"]["RUSTFS_SECRET_KEY"].startswith("${RUSTFS_SECRET_KEY:?")
        assert tdengine["environment"]["TAOS_ROOT_PASSWORD"].startswith("${TDENGINE_PASSWORD:?")

        assert django["environment"]["S3_PUBLIC_SECURE"] == "True"
        assert django["environment"]["S3_PUBLIC_ENDPOINT"].startswith("${S3_PUBLIC_ENDPOINT:?")
        assert django["environment"]["S3_ACCESS_KEY"].startswith("${RUSTFS_ACCESS_KEY:?")
        assert django["environment"]["S3_SECRET_KEY"].startswith("${RUSTFS_SECRET_KEY:?")
        assert django["environment"]["TDENGINE_PASSWORD"].startswith("${TDENGINE_PASSWORD:?")
