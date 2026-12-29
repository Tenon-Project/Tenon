"""清理审批自动过期废除后遗留的 ``terminal_audit.approval_expire_hours`` 设置行。

产品裁决（2026-11-16）：审批请求挂起后无限等待人工决策，不再自动过期。
``terminal_audit.approval_expire_hours`` 配置项与 ``core_approval``
``ApprovalRequest.expires_at`` 列一并废除，但该配置的存量行仍留在
``setting`` 表里，每个进程启动都会被配置聚合读到已删除的 ConfigItem。

``runserver`` 启动前会自动执行 ``migrate``，本迁移执行后遗留配置自然消失，
无需额外命令。

边界约束：只删除本项自己的历史设置行，不触碰其他键；删除幂等，重复执行
不会报错。反向迁移不恢复被删的行（该配置项已随过期语义一并废除，无等价项）。
"""

from __future__ import annotations

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor


#: 审批自动过期废除后不再有任何宿主配置实体接管的设置键。
LEGACY_SETTING_KEYS: tuple[str, ...] = (
    "terminal_audit.approval_expire_hours",
)


def remove_legacy_approval_expire_hours(
    apps: Apps,
    schema_editor: BaseDatabaseSchemaEditor | None,
) -> int:
    """删除遗留的 ``terminal_audit.approval_expire_hours`` 设置行。

    Parameters
    ----------
    apps:
        迁移上下文中的历史应用注册表。
    schema_editor:
        迁移执行器；本迁移不涉及 schema 变更，允许为 None。

    Returns
    -------
    int
        实际删除的设置行数。
    """
    Settings = apps.get_model("setting", "Settings")
    queryset = Settings.objects.filter(key__in=LEGACY_SETTING_KEYS)
    matched = queryset.count()
    if matched:
        queryset.delete()
    return matched


class Migration(migrations.Migration):
    """移除已退役的审批过期小时数设置。"""

    dependencies = [
        ("setting", "0017_convert_editor_assist_ms_to_seconds"),
    ]

    operations = [
        migrations.RunPython(remove_legacy_approval_expire_hours, migrations.RunPython.noop),
    ]
