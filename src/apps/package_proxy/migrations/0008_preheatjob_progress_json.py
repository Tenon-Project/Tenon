"""为预热任务增加进度 JSON 字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """给 PreheatJob 添加 progress_json 进度字段。"""

    dependencies = [("package_proxy", "0007_cleanup_execution")]
    operations = [migrations.AddField(model_name="preheatjob", name="progress_json",
                                     field=models.JSONField("预热进度", default=dict, blank=True,
                                                            db_default=models.Value({}, output_field=models.JSONField())))]
