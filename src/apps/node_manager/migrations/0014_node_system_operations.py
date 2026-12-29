# Generated manually for the node system-operation state machine.
"""迁移：创建节点受控系统操作（重启/关机）状态机表。"""

import uuid

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """建 node_system_operations 表：幂等键、超时截止与活跃操作唯一约束。"""

    dependencies = [
        ("node_manager", "0014_expand_node_base_info_text_fields"),
        ("user_manager", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="NodeSystemOperation",
            fields=[
                ("operation_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False, verbose_name="操作 ID")),
                ("operation", models.CharField(choices=[("reboot", "重启操作系统"), ("shutdown", "关闭操作系统")], max_length=16, verbose_name="操作类型")),
                ("status", models.CharField(choices=[("pending", "等待下发"), ("sent", "已下发"), ("accepted", "节点已接受"), ("executing", "正在执行"), ("succeeded", "执行成功"), ("failed", "执行失败"), ("timeout", "执行超时"), ("cancelled", "已取消")], default="pending", max_length=16, verbose_name="操作状态")),
                ("idempotency_key", models.CharField(max_length=96, verbose_name="幂等键")),
                ("reason", models.CharField(blank=True, default="", max_length=512, verbose_name="操作原因")),
                ("force", models.BooleanField(default=False, verbose_name="是否强制操作")),
                ("source", models.CharField(default="api", max_length=32, verbose_name="操作来源")),
                ("affected_task_count", models.PositiveIntegerField(default=0, verbose_name="受影响运行任务数")),
                ("submitted_at", models.DateTimeField(auto_now_add=True, verbose_name="提交时间")),
                ("sent_at", models.DateTimeField(blank=True, null=True, verbose_name="下发时间")),
                ("accepted_at", models.DateTimeField(blank=True, null=True, verbose_name="接受时间")),
                ("offline_observed_at", models.DateTimeField(blank=True, null=True, verbose_name="离线确认时间")),
                ("completed_at", models.DateTimeField(blank=True, null=True, verbose_name="完成时间")),
                ("deadline_at", models.DateTimeField(verbose_name="超时截止时间")),
                ("error_code", models.CharField(blank=True, default="", max_length=64, verbose_name="错误码")),
                ("error_message", models.CharField(blank=True, default="", max_length=1024, verbose_name="错误信息")),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="system_operations", to="node_manager.node")),
                ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_system_operations", to="user_manager.user")),
            ],
            options={"db_table": "node_system_operations", "db_table_comment": "节点受控系统操作"},
        ),
        migrations.AddIndex(model_name="nodesystemoperation", index=models.Index(fields=["node", "status"], name="node_sys_op_node_status_idx")),
        migrations.AddIndex(model_name="nodesystemoperation", index=models.Index(fields=["deadline_at"], name="node_sys_op_deadline_idx")),
        migrations.AddConstraint(model_name="nodesystemoperation", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_sys_op_idempotency")),
        migrations.AddConstraint(model_name="nodesystemoperation", constraint=models.UniqueConstraint(condition=models.Q(("status__in", ["pending", "sent", "accepted", "executing"])), fields=("node",), name="uniq_active_node_sys_op")),
    ]
