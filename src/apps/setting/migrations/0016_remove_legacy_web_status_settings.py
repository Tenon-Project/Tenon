"""清理随 ``apps/web_status`` 移除而遗留的设置行。

站点监控已剥离为 site_watch 插件，但 ``web_status.*`` 设置行仍留在
``setting`` 表里。该 section 既没有宿主配置实体，也不属于任何已安装插件
（``Settings.load_config`` 只对已安装插件的 section 静默跳过），因此每个
进程启动都会聚合出一条 "Config entity section not found" 告警。

``runserver`` 启动前会自动执行 ``migrate``，所以本迁移执行后遗留告警自然
消失，无需额外命令。

边界约束：宿主迁移只删除自己的历史数据，不向插件命名空间
（``plugin.*``）写入任何键，也不依赖具体插件 ID；等价配置由插件设置项
自行提供。删除是幂等的，重复执行不会报错，也不会产生新的设置行。

注意：本迁移是纯删除，反向迁移不会恢复被删的行。运维若曾把
``web_status.timeout`` 等值调离默认（例如改为 30 秒），回滚数据库结构后
该自定义值不会回来，需要到站点监控插件设置里按等价项重新配置。
"""

from __future__ import annotations

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor


#: 随 ``apps/web_status`` 一起移除、且没有任何宿主配置实体接管的设置键。
LEGACY_SETTING_KEYS: tuple[str, ...] = (
    "web_status.heartbeat",
    "web_status.timeout",
    "web_status.log_retention_days",
    "web_status.default_max_retries",
    "web_status.default_retry_interval",
    "web_status.cert_expiry_warning_days",
)


def remove_legacy_web_status_settings(
    apps: Apps,
    schema_editor: BaseDatabaseSchemaEditor | None,
) -> int:
    """删除遗留的 ``web_status.*`` 设置行。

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
    """删除 web_status 遗留设置行。"""

    dependencies = [
        ("setting", "0015_rename_settings_field_to_key"),
    ]

    operations = [
        migrations.RunPython(remove_legacy_web_status_settings, migrations.RunPython.noop),
    ]