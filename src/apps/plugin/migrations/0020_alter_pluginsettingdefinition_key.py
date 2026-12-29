"""迁移：插件设置定义键字段长度扩至 120。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AlterField：pluginsettingdefinition.key max_length 120。"""

    dependencies = [
        ("plugin", "0019_plugin_secret_user_fks"),
    ]

    operations = [
        migrations.AlterField(
            model_name="pluginsettingdefinition",
            name="key",
            field=models.CharField(max_length=120, verbose_name="设置项键"),
        ),
    ]
