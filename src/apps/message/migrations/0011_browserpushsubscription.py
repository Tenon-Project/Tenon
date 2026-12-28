"""创建浏览器消息推送订阅表，存储 Web Push 凭据。"""

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """创建 BrowserPushSubscription 表。"""

    dependencies = [
        ('message', '0010_message_correlation_key_usermessage_resolution_state_and_more'),
    ]
    operations = [
        migrations.CreateModel(
            name='BrowserPushSubscription',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('endpoint_hash', models.CharField(max_length=64, unique=True)),
                ('credentials_ciphertext', models.TextField()),
                ('application_key', models.CharField(max_length=100)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                                          related_name='browser_push_subscriptions', to='user_manager.user')),
            ],
            options={'db_table': 'browser_push_subscription', 'db_table_comment': '浏览器消息推送订阅'},
        ),
    ]
