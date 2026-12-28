"""本插件不得保留未声明的数据库或系统 ORM 边界。

历史：本测试原先一并覆盖 `agent-core` / `agent-ops-module`——两者已迁入
宿主并删除，不再是插件。按目录所有权，插件测试只应覆盖自己。
"""

from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

from pathlib import Path

import yaml


PLUGIN_ROOTS = (plugin_paths_for(__file__).root,)


def _backend_source(plugin_root: Path) -> str:
    """拼接插件后端全部 Python 源码，供静态越界断言使用。

    Args:
        plugin_root: 插件根目录。

    Returns:
        按文件名排序拼接后的源码文本。
    """
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((plugin_root / "backend").rglob("*.py"))
    )


def test_agent_plugins_have_no_system_database_grants_or_host_orm_access():
    """Agent 数据仅可通过已声明的 SDK 仓储与系统客户端访问。"""
    for plugin_root in PLUGIN_ROOTS:
        manifest = yaml.safe_load((plugin_root / "plugin.yaml").read_text(encoding="utf-8"))
        permissions = {
            item["permission"]
            for item in manifest.get("permissions", ())
            if isinstance(item, dict) and isinstance(item.get("permission"), str)
        }
        source = _backend_source(plugin_root)

        assert manifest.get("api_version") == 2, plugin_root.name
        assert manifest.get("sdk_version") == "^3.0", plugin_root.name
        assert "database_access" not in manifest, plugin_root.name
        assert not {"database.read", "database.write"} & permissions, plugin_root.name
        assert "src.apps.user_manager.models" not in source, plugin_root.name
        assert "src.apps.node_manager.models" not in source, plugin_root.name
        assert "db_model('user_manager." not in source, plugin_root.name
        assert 'db_model("user_manager.' not in source, plugin_root.name
