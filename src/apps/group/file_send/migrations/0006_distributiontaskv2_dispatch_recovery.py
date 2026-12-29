"""迁移：文件分发任务 v2 增加派发租约/代次字段与恢复扫描索引。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """补 dispatch_claim_token/claimed_at/enqueued_at/generation 及滞留扫描索引。"""

    dependencies = [
        ("file_send", "0005_alter_distributiontaskv2_creator_and_more"),
    ]

    operations = [
        migrations.AddField(
            model_name="distributiontaskv2",
            name="dispatch_claim_token",
            field=models.CharField(blank=True, default="", max_length=32, verbose_name="派发租约令牌"),
        ),
        migrations.AddField(
            model_name="distributiontaskv2",
            name="dispatch_claimed_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="派发租约时间"),
        ),
        migrations.AddField(
            model_name="distributiontaskv2",
            name="dispatch_enqueued_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="最近派发入队时间"),
        ),
        migrations.AddField(
            model_name="distributiontaskv2",
            name="dispatch_generation",
            field=models.PositiveIntegerField(default=0, verbose_name="派发代次"),
        ),
        migrations.AddIndex(
            model_name="distributiontaskv2",
            index=models.Index(fields=["status", "dispatch_enqueued_at"], name="file_v2_status_enq_idx"),
        ),
        migrations.AddIndex(
            model_name="distributiontaskv2",
            index=models.Index(fields=["status", "dispatch_claimed_at"], name="file_v2_status_claim_idx"),
        ),
        migrations.AddIndex(
            model_name="distributionnodeprogress",
            index=models.Index(fields=["status", "updated_at"], name="file_v2_progress_stale_idx"),
        ),
    ]
