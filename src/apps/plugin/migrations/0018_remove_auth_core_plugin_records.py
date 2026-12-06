from django.db import migrations


REMOVED_CORE_PLUGIN_IDS = (
    "2fa-core",
    "captcha-core",
    "oauth2-core",
)


def remove_auth_core_plugin_records(apps, schema_editor):
    Plugin = apps.get_model("plugin", "Plugin")
    Plugin.objects.filter(name__in=REMOVED_CORE_PLUGIN_IDS).delete()
    Plugin.objects.filter(directory_name__in=REMOVED_CORE_PLUGIN_IDS).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("plugin", "0017_remove_approval_core_plugin_record"),
    ]

    operations = [
        migrations.RunPython(remove_auth_core_plugin_records, migrations.RunPython.noop),
    ]
