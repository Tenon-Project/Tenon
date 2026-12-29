"""创建消息渠道投递记录模型 MessageChannelDelivery。"""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """消息渠道投递模型迁移。"""

    dependencies = [
        ('message', '0008_messagechanneltemplate_messagetemplateconfig_and_more'),
    ]

    operations = [
        migrations.CreateModel(
            name='MessageChannelDelivery',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('scope_id', models.CharField(max_length=128, verbose_name='投递标识')),
                ('channel_id', models.CharField(max_length=64, verbose_name='渠道标识')),
                ('claim_token', models.UUIDField(null=True, unique=True, verbose_name='认领凭证')),
                ('claim_expires_at', models.DateTimeField(null=True, verbose_name='认领到期时间')),
                ('delivered_at', models.DateTimeField(null=True, verbose_name='投递完成时间')),
                ('recipient', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='user_manager.user')),
            ],
            options={
                'db_table': 'message_channel_delivery',
                'constraints': [models.UniqueConstraint(fields=('scope_id', 'channel_id', 'recipient'), name='uniq_message_channel_recipient')],
            },
        ),
    ]
