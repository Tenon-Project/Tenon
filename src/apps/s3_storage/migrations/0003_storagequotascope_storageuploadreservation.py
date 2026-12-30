import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('s3_storage', '0002_s3fallbackobject_content_type'),
    ]

    operations = [
        migrations.CreateModel(
            name='StorageQuotaScope',
            fields=[
                ('scope', models.CharField(max_length=64, primary_key=True, serialize=False)),
                ('swept_through', models.DateTimeField(null=True)),
            ],
        ),
        migrations.CreateModel(
            name='StorageUploadReservation',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('binding', models.CharField(max_length=64)),
                ('size', models.PositiveBigIntegerField()),
                ('expires_at', models.DateTimeField()),
                ('scope', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='s3_storage.storagequotascope')),
            ],
            options={
                'indexes': [models.Index(fields=['scope', 'expires_at'], name='s3_upload_expiry')],
                'constraints': [models.UniqueConstraint(fields=('scope', 'binding'), name='s3_unique_upload_binding')],
            },
        ),
    ]
