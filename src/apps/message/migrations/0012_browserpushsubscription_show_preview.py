"""为浏览器推送订阅增加通知预览开关字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """给 BrowserPushSubscription 添加 show_preview 开关。"""

    dependencies = [('message', '0011_browserpushsubscription')]

    operations = [
        migrations.AddField(
            model_name='browserpushsubscription',
            name='show_preview',
            field=models.BooleanField(default=False),
        ),
    ]
