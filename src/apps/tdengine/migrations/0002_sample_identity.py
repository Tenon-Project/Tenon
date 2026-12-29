"""清理 TDengine 降级表中的重复采样行，并为各族采样添加身份唯一约束。"""
from django.db import migrations, models
from django.db.models import Count, Max


_IDENTITIES = (
    ('telemetrynodeusage', 'td_fb_usage_sample_unique', ('node_uuid', 'ts')),
    ('telemetrycpucoreusage', 'td_fb_core_sample_unique', ('node_uuid', 'core_index', 'ts')),
    ('telemetrynetworkusage', 'td_fb_net_sample_unique', ('node_uuid', 'port_name', 'ts')),
    ('telemetryacceleratorusage', 'td_fb_acc_sample_unique', ('node_uuid', 'accelerator_id', 'ts')),
    ('telemetryacceleratorprocess', 'td_fb_proc_sample_unique', ('node_uuid', 'accelerator_id', 'pid', 'process_start_time_ns', 'ts')),
    ('telemetrypluginmetric', 'td_fb_metric_sample_unique', ('plugin_id', 'project_id', 'stream', 'entity_id', 'metric_name', 'sequence', 'partition', 'ts')),
)


def keep_latest_duplicates(apps, schema_editor) -> None:
    """保留身份相同的最新登记行，以便为旧数据添加唯一约束。"""
    for model_name, _, fields in _IDENTITIES:
        records = apps.get_model('tdengine', model_name).objects.using(schema_editor.connection.alias)
        duplicates = records.order_by().values(*fields).annotate(latest=Max('id'), copies=Count('id')).filter(copies__gt=1)
        for row in duplicates.iterator(chunk_size=256):
            records.filter(**{field: row[field] for field in fields}).exclude(pk=row['latest']).delete()


class Migration(migrations.Migration):
    """降级表采样身份约束迁移。"""

    dependencies = [('tdengine', '0001_initial')]

    operations = [
        migrations.RunPython(keep_latest_duplicates, migrations.RunPython.noop),
        *(
            migrations.AddConstraint(model_name=model, constraint=models.UniqueConstraint(fields=fields, name=name))
            for model, name, fields in _IDENTITIES
        ),
    ]
