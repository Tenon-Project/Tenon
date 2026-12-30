import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('package_proxy', '0008_preheatjob_progress_json'),
    ]

    operations = [
        migrations.CreateModel(
            name='PluginLockIntent',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('plugin_id', models.CharField(db_index=True, max_length=100)),
                ('holder_id', models.CharField(db_index=True, max_length=128)),
                ('sha256', models.CharField(max_length=64)),
                ('requested', models.BooleanField(default=False)),
                ('artifact', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='plugin_lock_intents', to='package_proxy.artifact')),
            ],
            options={
                'constraints': [models.UniqueConstraint(fields=('artifact', 'holder_id'), name='uniq_pip_plugin_lock_intent')],
            },
        ),
    ]
