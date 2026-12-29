# Generated for issue #22 — Trivy 漏洞扫描 + 标签不可变
"""迁移：容器镜像增加标签不可变标志与 Trivy 漏洞扫描结果字段。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """补 immutable 与扫描状态/时间/各等级漏洞计数字段。"""

    dependencies = [
        ('container_image', '0009_container_image_build_context'),
    ]

    operations = [
        migrations.AddField(
            model_name='containerimage',
            name='immutable',
            field=models.BooleanField(default=False, verbose_name='标签不可变'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='scan_status',
            field=models.CharField(
                choices=[
                    ('pending', '等待扫描'),
                    ('running', '扫描中'),
                    ('completed', '扫描完成'),
                    ('failed', '扫描失败'),
                    ('skipped', '跳过扫描'),
                ],
                default='pending',
                max_length=20,
                verbose_name='漏洞扫描状态',
            ),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='scan_timestamp',
            field=models.DateTimeField(blank=True, null=True, verbose_name='扫描时间'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='total_vulnerabilities',
            field=models.IntegerField(default=0, verbose_name='漏洞总数'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='critical_count',
            field=models.IntegerField(default=0, verbose_name='严重漏洞数'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='high_count',
            field=models.IntegerField(default=0, verbose_name='高危漏洞数'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='medium_count',
            field=models.IntegerField(default=0, verbose_name='中危漏洞数'),
        ),
        migrations.AddField(
            model_name='containerimage',
            name='low_count',
            field=models.IntegerField(default=0, verbose_name='低危漏洞数'),
        ),
    ]
