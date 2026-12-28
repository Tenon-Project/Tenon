import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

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
