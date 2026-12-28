"""删除历史遗留的 approval-core 插件记录。"""
from django.db import migrations


def remove_approval_core_plugin_record(apps, schema_editor):
    """按名称与目录名删除 ``approval-core`` 插件行。"""
    Plugin = apps.get_model("plugin", "Plugin")
    Plugin.objects.filter(name="approval-core").delete()
    Plugin.objects.filter(directory_name="approval-core").delete()


class Migration(migrations.Migration):
    """清理 approval-core 旧插件记录（不可逆）。"""

    dependencies = [
        ("plugin", "0016_remove_pluginauditactiondefinition_uniq_plugin_audit_action_and_more"),
    ]

    operations = [
        migrations.RunPython(remove_approval_core_plugin_record, migrations.RunPython.noop),
    ]
