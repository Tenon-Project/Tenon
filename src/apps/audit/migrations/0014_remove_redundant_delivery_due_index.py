"""迁移：为 AuditDelivery.next_attempt_at 设置时区感知的默认值。"""

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    """AlterField：next_attempt_at 默认值改为 timezone.now。"""

    dependencies = [
        ('audit', '0013_audit_delivery'),
    ]

    operations = [
        migrations.AlterField(
            model_name='auditdelivery',
            name='next_attempt_at',
            field=models.DateTimeField(default=django.utils.timezone.now),
        ),
    ]
