"""数据迁移：删除已废弃的内置认证核心插件（2fa-core、captcha-core、oauth2-core）记录。"""
from django.db import migrations


REMOVED_CORE_PLUGIN_IDS = (
    "2fa-core",
    "captcha-core",
    "oauth2-core",
)


def remove_auth_core_plugin_records(apps, schema_editor):
    """按插件名称与目录名删除已移除的核心插件记录。"""
    Plugin = apps.get_model("plugin", "Plugin")
    Plugin.objects.filter(name__in=REMOVED_CORE_PLUGIN_IDS).delete()
    Plugin.objects.filter(directory_name__in=REMOVED_CORE_PLUGIN_IDS).delete()


class Migration(migrations.Migration):
    """清理 2fa-core / captcha-core / oauth2-core 的插件记录。"""

    dependencies = [
        ("plugin", "0017_remove_approval_core_plugin_record"),
    ]

    operations = [
        migrations.RunPython(remove_auth_core_plugin_records, migrations.RunPython.noop),
    ]
