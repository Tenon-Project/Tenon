"""DATABASE_URL 部署契约回归测试。

dj-config-url 0.1.x 的 ``parse()`` 结果不含 ``TIME_ZONE``，而 Django 5.2 的
postgresql 后端 ``ensure_connection`` 会直接索引该键；缺失时任何走
DATABASE_URL 的 Postgres 部署在首次连接即 ``KeyError: 'TIME_ZONE'``。
该缺陷随依赖解析版本漂移（新版 dj-config-url 会带 TIME_ZONE），因此本测试
用 PYTHONPATH shadow 模块固定复刻 0.1.1 的最小 parse 语义，保证回归始终
可复现（settings.py 必须补齐该键）。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[4]

# 复刻 dj-config-url 0.1.1 的最小 parse：不含 TIME_ZONE / OPTIONS / CONN_MAX_AGE。
_SHADOW_DJ_CONFIG_URL = '''
def parse(url, engine=None, conn_max_age=0, ssl_require=False, **kwargs):
    from urllib.parse import urlparse, unquote
    parsed = urlparse(url)
    engine_map = {
        "postgres": "django.db.backends.postgresql",
        "postgresql": "django.db.backends.postgresql",
        "mysql": "django.db.backends.mysql",
        "sqlite": "django.db.backends.sqlite3",
    }
    scheme = parsed.scheme.split("+")[0]
    result = {
        "ENGINE": engine or engine_map.get(scheme, ""),
        "HOST": parsed.hostname or "",
        "PORT": str(parsed.port or ""),
        "NAME": unquote(parsed.path.lstrip("/")) if parsed.path else "",
        "USER": unquote(parsed.username or ""),
        "PASSWORD": unquote(parsed.password or ""),
    }
    if scheme == "sqlite":
        result["ENGINE"] = "django.db.backends.sqlite3"
        result["NAME"] = unquote(parsed.path) or parsed.netloc
        result["HOST"] = ""
        result["PORT"] = ""
        result["USER"] = ""
        result["PASSWORD"] = ""
    return result


def config(url, **kwargs):
    return parse(url, **kwargs)
'''

_SHADOW_DJ_DATABASE_URL = "from dj_config_url import *\n"

_PROBE = """
import json, os
import django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
os.environ["SKIP_READY_DB_ACCESS"] = "1"
django.setup()
from django.conf import settings
default = settings.DATABASES["default"]
print(json.dumps({
    "engine": default.get("ENGINE"),
    "keys": sorted(default.keys()),
}))
"""


def _probe(database_url: str, python_path: str) -> dict:
    """在子进程中以指定 PYTHONPATH 与 DATABASE_URL 探测 default 数据库配置。"""
    merged_python_path = f"{python_path}:{_REPO_ROOT}" if python_path else str(_REPO_ROOT)
    env = {**os.environ, "PYTHONPATH": merged_python_path, "DATABASE_URL": database_url}
    result = subprocess.run(
        [sys.executable, "-c", _PROBE],
        input="",
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
        env=env,
        timeout=180,
    )
    if result.returncode != 0:
        raise AssertionError(f"settings 探针失败: {result.stderr[-600:]}")
    for line in reversed(result.stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise AssertionError(f"探针输出无效: {result.stdout[-300:]}")


def test_postgres_url_survives_minimal_dj_config_url(tmp_path: pytest.TempPathFactory) -> None:
    """影子 0.1.1 parse 语义下，postgres URL 构造的配置仍必须含 TIME_ZONE。"""
    shadow_dir = Path(str(tmp_path)) / "shadow"
    shadow_dir.mkdir(exist_ok=True)
    (shadow_dir / "dj_config_url.py").write_text(_SHADOW_DJ_CONFIG_URL, encoding="utf-8")
    (shadow_dir / "dj_database_url.py").write_text(_SHADOW_DJ_DATABASE_URL, encoding="utf-8")

    probe = _probe(
        "postgres://user:pass@127.0.0.1:5432/dbname",
        str(shadow_dir),
    )
    assert probe["engine"] == "django.db.backends.postgresql"
    assert "TIME_ZONE" in probe["keys"]


def test_sqlite_fallback_still_works_without_database_url() -> None:
    """无 DATABASE_URL 时不走 URL 解析路径（DEBUG 模式 SQLite 兜底）。"""
    probe = _probe("", "")
    assert probe["engine"] == "django.db.backends.sqlite3"
