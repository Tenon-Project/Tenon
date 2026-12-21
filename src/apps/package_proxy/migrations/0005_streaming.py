from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('package_proxy', '0004_preheatjob_preheatitem_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='artifact',
            name='read_until',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='downloadattempt',
            name='available_bytes',
            field=models.PositiveBigIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='downloadattempt',
            name='cleaned_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='downloadattempt',
            name='heartbeat',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='downloadattempt',
            name='reserved_bytes',
            field=models.PositiveBigIntegerField(default=0),
        ),
    ]
