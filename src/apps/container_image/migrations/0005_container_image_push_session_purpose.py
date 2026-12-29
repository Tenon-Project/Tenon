"""迁移：镜像推送会话增加 push/pull 用途字段。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AddField：containerimagepushsession.purpose 区分推拉方向。"""

    dependencies = [
        ('container_image', '0004_container_image_push_session'),
    ]

    operations = [
        migrations.AddField(
            model_name='containerimagepushsession',
            name='purpose',
            field=models.CharField(
                choices=[('push', 'Push'), ('pull', 'Pull')],
                default='push',
                max_length=16,
                verbose_name='用途',
            ),
        ),
    ]
