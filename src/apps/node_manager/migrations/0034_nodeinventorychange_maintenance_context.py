from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0033_node_log_follow_session")]

    operations = [
        migrations.AddField(
            model_name="nodeinventorychange",
            name="maintenance_context",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
