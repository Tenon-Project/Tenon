from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('node_manager', '0003_delete_usage_data_models'),
    ]

    operations = [
        migrations.AddField(
            model_name='node',
            name='token_ciphertext',
            field=models.TextField(null=True, verbose_name='节点Token密文'),
        ),
    ]
