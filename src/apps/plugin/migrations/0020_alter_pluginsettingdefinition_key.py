from django.db import migrations, models


class Migration(migrations.Migration):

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
