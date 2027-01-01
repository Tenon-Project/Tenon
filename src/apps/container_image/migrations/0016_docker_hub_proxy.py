from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('container_image', '0015_alter_dockerregistryaccount_encrypted_password')]

    operations = [
        migrations.AddField(model_name='dockerregistryaccount', name='proxy_url',
                            field=models.CharField('Docker Hub 专用代理', max_length=500, blank=True, default='', db_default='')),
        migrations.AddField(model_name='dockerregistryaccount', name='encrypted_proxy_credentials',
                            field=models.TextField(blank=True, default='', db_default='', editable=False)),
    ]
