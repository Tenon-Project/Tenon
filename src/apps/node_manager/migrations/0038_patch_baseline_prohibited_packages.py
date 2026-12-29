"""迁移：补丁基线增加禁用软件包列表字段。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AddField：patchbaseline.prohibited_packages JSON 列表。"""

    dependencies = [("node_manager", "0037_patch_baseline_scope_and_support")]

    operations = [
        migrations.AddField(
            model_name="patchbaseline",
            name="prohibited_packages",
            field=models.JSONField(blank=True, default=list),
        ),
    ]
