from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("package_proxy", "0007_cleanup_execution")]
    operations = [migrations.AddField(model_name="preheatjob", name="progress_json",
                                     field=models.JSONField("预热进度", default=dict, blank=True,
                                                            db_default=models.Value({}, output_field=models.JSONField())))]
