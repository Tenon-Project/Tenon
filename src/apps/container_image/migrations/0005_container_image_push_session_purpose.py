from django.db import migrations, models


class Migration(migrations.Migration):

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
