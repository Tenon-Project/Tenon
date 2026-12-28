"""验证 API v2 中 Panel→Node 方向的节点动作声明无需 Panel 端 handler。"""

from __future__ import annotations

import yaml

from src.plugin_sdk.tools.manifest import validate_plugin_directory
from src.plugin_sdk.tools.scaffold import scaffold_plugin


def _permission(name: str) -> dict[str, object]:
    """构造一条测试用的权限声明字典。"""
    return {
        "permission": name,
        "purpose": {"zh-CN": "测试节点动作声明", "en": "Test node action declaration"},
        "effect": {"zh-CN": "允许测试动作", "en": "Allows the test action"},
    }


def test_api_v2_panel_to_node_actions_do_not_require_panel_handlers(tmp_path):
    """验证面板到节点方向的节点动作只需声明权限与通道，不要求 Panel 端 handler。"""
    result = scaffold_plugin("node_bundle", tmp_path)
    manifest_path = tmp_path / "node_bundle" / "plugin.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["permissions"].extend((_permission("node.action"), _permission("node.action.critical")))
    manifest["boundary_tokens"] = ["node:bundle_"]
    manifest["node_bundle"] = {"path": "node", "permissions": ["node.action"]}
    manifest["node_actions"] = [{
        "name": "prepare",
        "direction": "panel_to_node",
        "needs_signature": True,
        "protocol_version": 1,
        "channel": "command",
    }]
    manifest_path.write_text(yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False), encoding="utf-8")

    report = validate_plugin_directory(result.plugin_dir)

    assert report.valid, [issue.to_dict() for issue in report.issues]
