from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0045_nodesystemoperation_reservation_release")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_participants",
            field=models.JSONField(default=list, verbose_name="插件工作负载保留参与者"),
        ),
    ]
