from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0050_nodesystemprofile_system_role")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_release_claim_token",
            field=models.CharField(blank=True, default="", max_length=32, verbose_name="插件工作负载释放认领令牌"),
        ),
    ]
