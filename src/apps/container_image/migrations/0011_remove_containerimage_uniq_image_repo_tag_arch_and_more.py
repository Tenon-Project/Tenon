# Legacy merge point kept so installations that already saw the old filename
# can move forward without removing Docker Build Context fields again.
"""遗留合并点迁移：重新声明容器镜像不可变标记字段定义，保持迁移链一致。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """容器镜像不可变字段重声明迁移。"""

    dependencies = [
        ('container_image', '0010_container_image_scan_immutable'),
    ]

    operations = [
        migrations.AlterField(
            model_name='containerimage',
            name='immutable',
            field=models.BooleanField(default=False, verbose_name='不可变标签'),
        ),
    ]
