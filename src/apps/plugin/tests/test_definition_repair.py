"""插件审计动作定义（audit_actions）缺失自修复与拒绝逻辑单元测试。"""
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest

django.setup()

from src.apps.plugin.core.definitions import (
    PluginDefinitionError,
    normalize_audit_module,
    write_plugin_audit,
)
from src.apps.plugin.models import Plugin, PluginAuditActionDefinition


@pytest.mark.django_db
def test_write_plugin_audit_repairs_missing_definition_from_loaded_manifest(monkeypatch):
    """写审计时若定义缺失，从已加载清单自动补建审计动作定义。"""
    from src.apps.plugin.core.loader import PluginLoader

    plugin = Plugin.objects.create(
        name="repair-plugin",
        version="0.1.0",
        directory_name="repair-plugin",
        manifest={},
        permissions=["audit.define", "audit.write"],
        status="enabled",
    )
    manifest = {
        "id": "repair-plugin",
        "name": "Repair Plugin",
        "version": "0.1.0",
        "permissions": [
            {
                "permission": "audit.define",
                "purpose": "定义审计项",
                "effect": "允许注册审计动作",
            },
            {
                "permission": "audit.write",
                "purpose": "写入审计",
                "effect": "允许记录审计日志",
            },
        ],
        "audit_actions": [
            {
                "action": "repair.audit",
                "module": "Repair",
                "description": "修复缺失审计定义",
            },
        ],
    }
    written = []
    normalized_module = normalize_audit_module("repair-plugin", "Repair")

    monkeypatch.setattr(
        PluginLoader,
        "get_loaded_plugin",
        lambda self, plugin_id: {"manifest": manifest} if plugin_id == "repair-plugin" else None,
    )
    # 产品代码经 default_audit_publisher 写审计（auditTools 只是废弃兼容壳），
    # patch 必须打在真正的调用入口上。
    monkeypatch.setattr(
        "src.apps.core.audit.publisher.default_audit_publisher.write_audit",
        lambda user, action, module, content: written.append((user, action, module, content)),
    )

    assert PluginAuditActionDefinition.objects.filter(plugin=plugin).count() == 0

    write_plugin_audit(
        "repair-plugin",
        user=7,
        action="repair.audit",
        module="Repair",
        content="self-healed",
        permissions=["audit.define", "audit.write"],
    )

    assert PluginAuditActionDefinition.objects.filter(
        plugin=plugin,
        action="repair.audit",
        module=normalized_module,
        active=True,
    ).exists()
    assert written == [(7, "repair.audit", normalized_module, "self-healed")]


@pytest.mark.django_db
def test_write_plugin_audit_still_rejects_unknown_action_when_loaded_manifest_cannot_repair(monkeypatch):
    """已加载清单无法修复时，写审计仍拒绝未知动作。"""
    from src.apps.plugin.core.loader import PluginLoader

    Plugin.objects.create(
        name="repair-plugin",
        version="0.1.0",
        directory_name="repair-plugin",
        manifest={},
        permissions=["audit.define", "audit.write"],
        status="enabled",
    )
    monkeypatch.setattr(
        PluginLoader,
        "get_loaded_plugin",
        lambda self, plugin_id: {"manifest": {"id": "repair-plugin", "permissions": []}},
    )

    with pytest.raises(PluginDefinitionError, match="未注册审计项"):
        write_plugin_audit(
            "repair-plugin",
            user=7,
            action="repair.audit",
            module="Repair",
            content="missing",
            permissions=["audit.write"],
        )
