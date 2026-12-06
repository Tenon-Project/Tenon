from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0047_nodesystemoperation_reservation_plan")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_released_participants",
            field=models.JSONField(default=list, verbose_name="插件工作负载已释放参与者"),
        ),
    ]
