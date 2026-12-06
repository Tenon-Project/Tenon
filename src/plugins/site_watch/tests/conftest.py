"""site_watch 插件测试夹具。

迁移命令测试需要插件表存在；表由宿主 ``register_api_v2_models`` 按
manifest ``database_models`` 物化，与插件启用路径完全一致。

测试统一以 ``plugins.site_watch.backend`` 导入（与宿主加载器一致）。该包在
宿主尚未加载本插件时不存在，故在收集阶段先注册命名空间。
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from src.apps.plugin.core.database import register_api_v2_models
from src.tests.plugin_modules import ensure_plugin_namespace


PLUGIN_DIR = Path(__file__).resolve().parents[1]

# 注册 plugins.site_watch.backend 命名空间，使模块级的
# ``from plugins.site_watch.backend import x`` 在宿主未加载本插件时也可解析。
ensure_plugin_namespace("site_watch", exec_package_init=True)


@pytest.fixture(scope="session")
def plugin_tables_ready(django_db_setup, django_db_blocker):
    """按 manifest 物化插件表；仅首次调用执行建表。"""
    with django_db_blocker.unblock():
        manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
        register_api_v2_models("site_watch", manifest.get("database_models"))
    yield
