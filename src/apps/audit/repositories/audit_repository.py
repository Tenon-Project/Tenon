"""审计 ORM 写入仓储。

业务层与核心发布器不直接导入审计模型，统一经由该仓储落库。
"""
from __future__ import annotations

from django.db import transaction

from src.apps.audit.models import Audit, AuditExtension
from src.apps.core.contracts.audit import AuditRecord


class AuditRepository:
    """封装操作审计表及扩展表的持久化写入。"""

    @staticmethod
    @transaction.atomic
    def create_operation(record: AuditRecord) -> Audit:
        """在同一事务内持久化操作审计记录及其可选扩展行。

        基础审计与结构化扩展一起提交，避免额外的 WAL 同步及部分审计落库。

        Args:
            record: 描述操作事件的类型化 ``AuditRecord`` 对象。

        Returns:
            新建的 ``Audit`` 模型实例。
        """
        audit = Audit.objects.create(**AuditRepository.operation_fields(record))
        extension = AuditRepository.extension_fields(record)
        if extension is not None:
            AuditExtension.objects.create(audit=audit, **extension)
        from src.apps.audit.services.events import stage_audits
        stage_audits("operation", [audit])
        return audit

    @staticmethod
    def operation_fields(record: AuditRecord) -> dict:
        """同步与批量审计共享完全相同的字段投影。"""
        return dict(
            user_id=record.actor_id,
            category=record.category,
            module_id=record.module_id,
            action_id=record.action_id,
            severity=record.severity,
            action=record.action,
            action_key=record.action_key,
            action_params=record.action_params,
            module=record.module,
            module_key=record.module_key,
            module_params=record.module_params,
            content=record.content,
            content_key=record.content_key,
            content_params=record.content_params,
            actor_snapshot=record.actor_snapshot,
            node_snapshot=record.node_snapshot,
            group_snapshot=record.group_snapshot,
            plugin_snapshot=record.plugin_snapshot,
            ip=record.ip or None,
            user_agent=record.user_agent,
            request_id=record.request_id,
        )

    @staticmethod
    def extension_fields(record: AuditRecord) -> dict | None:
        """结构化扩展字段；空扩展不创建行。"""
        if record.payload or record.payload_schema_id:
            return dict(
                schema_id=record.payload_schema_id,
                schema_version=record.payload_schema_version or 1,
                payload=record.payload,
                target_type=record.target_type,
                target_id=record.target_id,
                related_node_uuid=record.related_node_uuid,
                related_user_id=record.related_user_id,
            )
        return None
