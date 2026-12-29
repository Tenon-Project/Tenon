"""为节点增加 token 密文字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """为 Node 增加 token_ciphertext 字段。"""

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
