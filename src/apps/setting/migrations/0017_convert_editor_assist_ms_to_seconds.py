"""把 ``editor_assist`` 的毫秒配置换算成秒。

补全超时与触发延迟原先以毫秒声明（``timeout_ms`` / ``debounce_ms``），
对人类输入不友好——用户想的是「3 秒」「0.35 秒」，却要换算成毫秒填写。
配置字段已更名为 ``timeout_s`` / ``debounce_s`` 并以秒为单位，本迁移把
存量毫秒行按 ``毫秒 ÷ 1000`` 换算写入新键后删除旧行。

边界约束：

- 仅当新键尚不存在时才写入，避免覆盖用户在升级后已显式保存的秒值；
- 旧键不存在时什么都不做，重复执行幂等；
- 只处理 ``editor_assist.*`` 自己的历史数据，不触碰其他 section 与插件
  命名空间（``plugin.*``）；
- 反向迁移为 no-op，不恢复旧键：字段已不存在，恢复只会再次产生孤儿行。
"""

from __future__ import annotations

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor


#: 旧毫秒键到新秒键的映射。
MS_TO_S_KEYS: dict[str, str] = {
    "editor_assist.timeout_ms": "editor_assist.timeout_s",
    "editor_assist.debounce_ms": "editor_assist.debounce_s",
}


def convert_editor_assist_ms_to_seconds(
    apps: Apps,
    schema_editor: BaseDatabaseSchemaEditor | None,
) -> int:
    """把毫秒设置行换算为秒并删除旧键。

    Parameters
    ----------
    apps:
        迁移上下文中的历史应用注册表。
    schema_editor:
        迁移执行器；本迁移不涉及 schema 变更，允许为 None。

    Returns
    -------
    int
        实际换算（写入新键）的设置行数。
    """
    Settings = apps.get_model("setting", "Settings")
    converted = 0
    for old_key, new_key in MS_TO_S_KEYS.items():
        legacy = Settings.objects.filter(key=old_key).first()
        if legacy is None:
            continue
        # 新键已存在说明用户升级后已重新配置，保留其显式值，仅清理旧行。
        if Settings.objects.filter(key=new_key).exists():
            legacy.delete()
            continue
        try:
            seconds = float(legacy.value) / 1000.0
        except (TypeError, ValueError):
            # 脏数据无法换算：删除旧行，让新键回落到代码默认值。
            legacy.delete()
            continue
        Settings.objects.create(
            key=new_key,
            value=f"{round(seconds, 2):g}",
            use_verify=legacy.use_verify,
            verify=legacy.verify,
        )
        legacy.delete()
        converted += 1
    return converted


class Migration(migrations.Migration):
    """把 editor_assist 存量毫秒配置换算为秒并删除旧键。"""

    dependencies = [
        ("setting", "0016_remove_legacy_web_status_settings"),
    ]

    operations = [
        migrations.RunPython(convert_editor_assist_ms_to_seconds, migrations.RunPython.noop),
    ]
