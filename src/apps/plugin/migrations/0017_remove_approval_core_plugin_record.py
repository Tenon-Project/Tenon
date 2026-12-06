from django.db import migrations


def remove_approval_core_plugin_record(apps, schema_editor):
    Plugin = apps.get_model("plugin", "Plugin")
    Plugin.objects.filter(name="approval-core").delete()
    Plugin.objects.filter(directory_name="approval-core").delete()


class Migration(migrations.Migration):
    dependencies = [
        ("plugin", "0016_remove_pluginauditactiondefinition_uniq_plugin_audit_action_and_more"),
    ]

    operations = [
        migrations.RunPython(remove_approval_core_plugin_record, migrations.RunPython.noop),
    ]
