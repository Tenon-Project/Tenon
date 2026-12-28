"""为 Agent 增加每用户个性化设置表。"""
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """创建 Agent 每用户个性化设置表。"""

    dependencies = [
        ('agent', '0014_alter_agentrun_idempotency_key_and_more'),
    ]

    operations = [
        migrations.CreateModel(
            name='AgentUserPreference',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('base_style', models.CharField(choices=[('default', '默认'), ('professional', '专业可靠'), ('friendly', '亲和友善'), ('blunt', '直言不讳'), ('whimsical', '天马行空'), ('efficient', '高效务实'), ('sarcastic', '吐槽达人')], default='default', max_length=16, verbose_name='基础风格和语气')),
                ('warmth', models.CharField(choices=[('default', '默认'), ('enhanced', '增强'), ('reduced', '减弱')], default='default', max_length=16, verbose_name='亲切程度')),
                ('enthusiasm', models.CharField(choices=[('default', '默认'), ('enhanced', '增强'), ('reduced', '减弱')], default='default', max_length=16, verbose_name='热情程度')),
                ('emoji_usage', models.CharField(choices=[('default', '默认'), ('enhanced', '增强'), ('reduced', '减弱')], default='default', max_length=16, verbose_name='表情符号')),
                ('visual_answers', models.CharField(choices=[('default', '默认'), ('enhanced', '增强'), ('reduced', '减弱')], default='default', max_length=16, verbose_name='可视化回答')),
                ('headers_lists', models.CharField(choices=[('default', '默认'), ('concise', '简洁')], default='default', max_length=16, verbose_name='标题和列表')),
                ('custom_instructions', models.TextField(blank=True, default='', verbose_name='自定义指令')),
                ('show_dock', models.BooleanField(default=True, verbose_name='显示悬浮按钮')),
                ('updated_at', models.DateTimeField(auto_now=True, verbose_name='更新时间')),
                ('user', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='agent_preference', to='user_manager.user', verbose_name='用户')),
            ],
            options={
                'db_table': 'agent_user_preference',
                'verbose_name': 'Agent 个性化设置',
                'verbose_name_plural': 'Agent 个性化设置',
            },
        ),
    ]
