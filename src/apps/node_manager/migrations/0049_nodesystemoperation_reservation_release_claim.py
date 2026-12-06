from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0048_nodesystemoperation_reservation_released_participants")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_release_claimed_plugin",
            field=models.CharField(blank=True, default="", max_length=128, verbose_name="插件工作负载释放认领插件"),
        ),
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_release_claimed_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="插件工作负载释放认领时间"),
        ),
    ]
