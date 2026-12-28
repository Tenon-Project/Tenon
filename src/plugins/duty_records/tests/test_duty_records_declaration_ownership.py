"""值班记录插件自己的 Hook 与 V2 数据声明契约。"""
from __future__ import annotations

from pathlib import Path
import warnings

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.permissions import get_manifest_permission_names
from src.plugin_sdk.hook_registry import HookDefinitions, HookRegistry


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _effective_manifest() -> tuple[dict, dict]:
    """加载插件并合并 Hook 声明与 YAML 清单。

    Returns:
        二元组：Hook 装饰器导出的清单字典，以及与 YAML 合并后的生效清单。
    """
    loader = PluginLoader()
    manifest = loader.load_manifest(str(PLUGIN_DIR))
    plugin_class = loader._find_plugin_class(
        "duty_records",
        str(PLUGIN_DIR / "backend"),
        manifest,
        sandbox_disabled=False,
        permissions=get_manifest_permission_names(manifest),
    )
    hook_definitions = getattr(plugin_class, "_hook_definitions", HookDefinitions())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        effective = HookRegistry.merge_with_yaml(hook_definitions, manifest, "duty_records")
    return HookRegistry.to_manifest_dict(hook_definitions), effective


def test_duty_records_declares_its_v2_business_surface() -> None:
    """插件必须完整声明自己的路由、模型、前端与权限项。

    同时锁定不残留旧的 ``/duty/`` 路由前缀。
    """
    hook_manifest, effective = _effective_manifest()

    assert len(effective["api_routes"]) == 4
    assert len(effective["database_models"]) == 1
    assert len(effective["frontend"]) == 2
    assert len(hook_manifest["api_routes"]) == 4
    assert len(hook_manifest["frontend"]) == 2
    page = next(item for item in effective["frontend"] if item["type"] == "page")
    assert page["route"] == "/plugins/duty_records/page"
    assert page["entry"] == "DutyPage.vue"
    assert "/duty/" not in {item.get("route") for item in effective["frontend"]}

    declared_permissions = set(get_manifest_permission_names(effective))
    assert {
        "api.route",
        "frontend.dashboard",
        "frontend.page",
        "permission.define",
    } <= declared_permissions
    permission_items = {item["permission"] for item in effective["permission_items"]}
    assert {"view", "manage"} <= permission_items
