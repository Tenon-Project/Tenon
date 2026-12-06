# Legacy merge point kept so installations that already saw the old filename
# can move forward without removing Docker Build Context fields again.
from django.db import migrations, models


class Migration(migrations.Migration):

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
